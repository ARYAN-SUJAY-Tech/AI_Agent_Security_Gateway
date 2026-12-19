"""Built-in administrator sign-in end to end (real gateway and PostgreSQL).

Opt-in: set ASG_TEST_DATABASE_URL to a dedicated disposable database.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from mcp_upstream_fixture import running_upstream
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from test_control_plane import apply_migrations, ok  # noqa: F401
from test_mcp_interoperability import TEST_DATABASE_URL, gateway_settings, running_gateway

from app.auth import local
from app.cli.local_admin import add_member, create_owner, reset_password
from app.database.models import AdminLocalCredential, AdminSession, AdminUser, AuditEvent

pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="set ASG_TEST_DATABASE_URL to a dedicated PostgreSQL test database",
)
PASSWORD = "a much better password"


@dataclass
class LocalEnv:
    base: str
    http: httpx.AsyncClient
    sessions: async_sessionmaker[AsyncSession]

    async def post(self, path: str, body: Any = None, token: str | None = None) -> httpx.Response:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return await self.http.post(f"{self.base}/api/v1/{path}", json=body, headers=headers)

    async def login(self, email: str, password: str) -> httpx.Response:
        return await self.post("auth/local/login", {"email": email, "password": password})

    async def me(self, token: str) -> httpx.Response:
        return await self.http.get(
            f"{self.base}/api/v1/me", headers={"Authorization": f"Bearer {token}"}
        )

    async def owner(self) -> tuple[str, str, str]:
        """A new organization; returns (email, session token, organization id)."""
        suffix = uuid.uuid4().hex[:10]
        email = f"owner-{suffix}@acme.example"
        async with self.sessions() as session, session.begin():
            temporary = await create_owner(session, "Acme", f"acme-{suffix}", email)
        assert temporary is not None
        changed = await self.post(
            "auth/local/password",
            {"email": email, "current_password": temporary, "new_password": PASSWORD},
        )
        token = ok(changed)["token"]
        memberships = ok(await self.me(token))["memberships"]
        return email, token, memberships[0]["organization"]["id"]


@pytest.fixture
async def env() -> AsyncIterator[LocalEnv]:
    assert TEST_DATABASE_URL is not None
    engine = create_async_engine(TEST_DATABASE_URL)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with running_upstream() as upstream:
        settings = gateway_settings(
            upstream, admin_login="local", tool_drift_check_interval_seconds=0
        )
        async with running_gateway(settings) as mcp_url, httpx.AsyncClient(timeout=30) as http:
            yield LocalEnv(mcp_url.removesuffix("/mcp/"), http, sessions)
    await engine.dispose()


async def test_temporary_password_must_be_changed_and_works_once(env: LocalEnv) -> None:
    email = f"first-{uuid.uuid4().hex[:8]}@acme.example"
    async with env.sessions() as session, session.begin():
        temporary = await create_owner(session, "First", f"first-{uuid.uuid4().hex[:8]}", email)
    assert temporary is not None
    refused = await env.login(email, temporary)
    assert refused.status_code == 403
    assert refused.json()["detail"]["code"] == "PASSWORD_CHANGE_REQUIRED"
    weak = await env.post(
        "auth/local/password",
        {"email": email, "current_password": temporary, "new_password": "short"},
    )
    assert weak.status_code == 422 and weak.json()["detail"]["code"] == "WEAK_PASSWORD"
    changed = await env.post(
        "auth/local/password",
        {"email": email, "current_password": temporary, "new_password": PASSWORD},
    )
    assert changed.headers["cache-control"] == "no-store"
    assert ok(await env.me(ok(changed)["token"]))["email"] == email
    assert (await env.login(email, temporary)).status_code == 401
    assert (await env.login(email.upper(), PASSWORD)).status_code == 200


async def test_expired_temporary_password_is_refused(env: LocalEnv) -> None:
    email, _, _ = await env.owner()
    async with env.sessions() as session, session.begin():
        temporary = await reset_password(session, email)
    async with env.sessions() as session, session.begin():
        await session.execute(
            update(AdminLocalCredential)
            .where(AdminLocalCredential.temporary_until.is_not(None))
            .values(temporary_until=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert (await env.login(email, temporary)).status_code == 401


async def test_secrets_are_stored_only_as_digests(env: LocalEnv) -> None:
    email, token, _ = await env.owner()
    async with env.sessions() as session:
        user = await session.scalar(
            select(AdminUser).where(AdminUser.external_subject == f"local|{email}")
        )
        assert user is not None
        credential = await session.get(AdminLocalCredential, user.id)
        digests = (
            await session.scalars(
                select(AdminSession.token_digest).where(AdminSession.admin_user_id == user.id)
            )
        ).all()
    assert credential is not None and credential.password_hash.startswith("scrypt$")
    assert PASSWORD not in credential.password_hash
    assert digests and token not in digests


async def test_failures_lock_the_account_and_look_identical(env: LocalEnv) -> None:
    email, token, organization_id = await env.owner()
    unknown = await env.login(f"nobody-{uuid.uuid4().hex}@acme.example", "wrong password")
    failures = [await env.login(email, "wrong password") for _ in range(5)]
    locked = await env.login(email, PASSWORD)  # correct, but locked
    for response in [*failures, locked]:
        assert (response.status_code, response.json()) == (401, unknown.json())
    # Existing sessions survive, so an attacker cannot sign the owner out.
    assert (await env.me(token)).status_code == 200
    async with env.sessions() as session:
        events = (
            await session.scalars(
                select(AuditEvent.event_type).where(
                    AuditEvent.organization_id == uuid.UUID(organization_id)
                )
            )
        ).all()
    assert events.count("admin.login_locked") == 1
    async with env.sessions() as session, session.begin():
        temporary = await reset_password(session, email)  # the operator can always recover
    assert (await env.login(email, temporary)).status_code == 403
    assert (await env.me(token)).status_code == 401  # a reset ends every session


async def test_logout_expiry_and_password_change_end_sessions(env: LocalEnv) -> None:
    email, token, _ = await env.owner()
    second = ok(await env.login(email, PASSWORD))["token"]
    assert (await env.post("auth/local/logout", token=second)).status_code == 204
    assert (await env.me(second)).status_code == 401
    assert (await env.me(token)).status_code == 200
    third = ok(
        await env.post(
            "auth/local/password",
            {"email": email, "current_password": PASSWORD, "new_password": PASSWORD + "2"},
        )
    )["token"]
    assert (await env.me(token)).status_code == 401
    async with env.sessions() as session, session.begin():
        await session.execute(
            update(AdminSession)
            .where(AdminSession.token_digest == local._digest(third))
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert (await env.me(third)).status_code == 401


async def test_invite_returns_a_one_time_password_but_never_for_existing_accounts(
    env: LocalEnv,
) -> None:
    _, token, organization_id = await env.owner()
    victim_email, _, _ = await env.owner()

    async def invite(subject: str, role: str = "operator") -> httpx.Response:
        return await env.http.post(
            f"{env.base}/api/v1/memberships",
            json={"subject": subject, "role": role, "reason": "join the team"},
            headers={"Authorization": f"Bearer {token}", "X-Organization-ID": organization_id},
        )

    newcomer = f"new-{uuid.uuid4().hex[:8]}@acme.example"
    response = await invite(newcomer)
    created = ok(response, 201)
    assert response.headers["cache-control"] == "no-store"
    assert (await env.login(newcomer, created["temporary_password"])).status_code == 403
    assert (await invite(newcomer)).json()["detail"]["code"] == "MEMBERSHIP_EXISTS"
    # Another organization's administrator: no password reset, no membership.
    taken = await invite(victim_email)
    assert taken.status_code == 409
    assert taken.json()["detail"]["code"] == "LOCAL_ACCOUNT_EXISTS"
    assert (await env.login(victim_email, PASSWORD)).status_code == 200
    assert (await invite("not-an-email")).json()["detail"]["code"] == "INVALID_EMAIL"


async def test_server_operator_can_link_an_existing_account(env: LocalEnv) -> None:
    email, token, _ = await env.owner()
    slug = f"second-{uuid.uuid4().hex[:8]}"
    async with env.sessions() as session, session.begin():
        await create_owner(session, "Second", slug, f"{slug}@acme.example")
        assert await add_member(session, slug, email, "auditor") is None  # keeps the password
    roles = {m["role"] for m in ok(await env.me(token))["memberships"]}
    assert roles == {"owner", "auditor"}


async def test_agent_and_foreign_tokens_are_not_admin_sessions(env: LocalEnv) -> None:
    for token in ("asg_live_x.y", "eyJhbGciOiJub25lIn0.e30.", "asg_admin_", "asg_admin_guess"):
        assert (await env.me(token)).status_code == 401
