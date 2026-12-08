"""Milestone 8 end to end: upstream credentials through the API (WP8.1, WP8.2).

Real admin OIDC, the gateway over HTTP, a controlled upstream that *requires*
an Authorization header, the development secret provider and PostgreSQL.
A canary secret is used throughout; the tests prove it reaches the upstream
and nowhere else: not logs, audit rows, API responses or tool results.

Opt-in: set ASG_TEST_DATABASE_URL to a dedicated disposable database.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp_upstream_fixture import running_upstream
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from test_control_plane import (
    Admin,
    Env,
    approve_and_activate,
    discover,
    invoice_tool,
    latest_proposal,
    ok,
    propose,
    running_idp,
)
from test_mcp_interoperability import (
    TEST_DATABASE_URL,
    _alembic,
    gateway_settings,
    mcp_client,
    running_gateway,
)

from app.core.logging import JsonFormatter

pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="set ASG_TEST_DATABASE_URL to a dedicated PostgreSQL test database",
)
CANARY = "canary-UPSTREAM-SECRET-91c4e2b7"
CANARY_2 = "canary-ROTATED-SECRET-5d0a3f18"


@pytest.fixture(scope="module", autouse=True)
def apply_migrations() -> None:
    _alembic("upgrade", "head")


class LeakRecorder(logging.Handler):
    """Captures every log record in every form a sink might store it."""

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []
        self._json = JsonFormatter()

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self._json.format(record))
        self.lines.append(record.getMessage())
        self.lines.append(repr(record.__dict__))


@dataclass
class CredEnv:
    env: Env
    secrets: Path
    log: LeakRecorder
    responses: list[str] = field(default_factory=list)

    def store(self, path: str, value: str) -> None:
        document = json.loads(self.secrets.read_text()) if self.secrets.exists() else {}
        document[path] = value
        self.secrets.write_text(json.dumps(document))

    async def call(self, admin: Admin, method: str, path: str, **kwargs: Any) -> httpx.Response:
        response = await self.env.call(admin, method, path, **kwargs)
        self.responses.append(response.text)
        return response


@pytest.fixture
async def cenv(tmp_path) -> AsyncIterator[CredEnv]:
    assert TEST_DATABASE_URL is not None
    engine = create_async_engine(TEST_DATABASE_URL, pool_pre_ping=True)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    secrets = tmp_path / "secrets.json"
    secrets.write_text("{}")
    async with running_idp() as idp, running_upstream() as upstream:
        upstream.tool_definitions = [invoice_tool()]
        settings = gateway_settings(
            upstream,
            log_level="DEBUG",
            admin_oidc_issuer=idp.issuer,
            admin_oidc_audience="asg-admin",
            admin_oidc_jwks_url=f"{idp.issuer}/jwks",
            tool_drift_check_interval_seconds=0,
            secret_provider="development",
            development_secrets_file=str(secrets),
            secret_cache_ttl_seconds=0,  # every call hits the provider (outage test)
        )
        async with running_gateway(settings) as mcp_url, httpx.AsyncClient(timeout=30) as http:
            recorder = LeakRecorder()
            logging.getLogger().addHandler(recorder)  # after the app configured logging
            try:
                yield CredEnv(
                    env=Env(
                        upstream=upstream,
                        base=mcp_url.removesuffix("/mcp/"),
                        mcp_url=mcp_url,
                        idp=idp,
                        sessions=sessions,
                        http=http,
                    ),
                    secrets=secrets,
                    log=recorder,
                )
            finally:
                logging.getLogger().removeHandler(recorder)
    await engine.dispose()


@dataclass
class Setup:
    owner: Admin
    operator: Admin
    upstream_id: str
    tool_name: str
    agent_token: str
    secret_path: str


async def bind(c: CredEnv, admin: Admin, upstream_id: str, body: dict[str, Any]) -> httpx.Response:
    current = ok(await c.call(admin, "GET", f"/api/v1/upstream-servers/{upstream_id}"))
    return await c.call(
        admin,
        "PUT",
        f"/api/v1/upstream-servers/{upstream_id}/credential",
        json={"reason": "bind upstream credential", **body},
        if_match=f'"{current["revision"]}"',
    )


async def setup_protected_tool(c: CredEnv) -> Setup:
    env = c.env
    organization_id = await env.organization()
    owner = await env.admin(organization_id, "owner")
    operator = await env.admin(organization_id, "operator")
    secret_path = f"asg/{organization_id}/billing"
    c.store(f"{secret_path}#token", CANARY)
    env.upstream.required_authorization = f"Bearer {CANARY}"

    upstream = ok(
        await c.call(
            owner,
            "POST",
            "/api/v1/upstream-servers",
            json={"name": "billing", "endpoint_url": env.upstream.endpoint, "reason": "onboard"},
        ),
        201,
    )
    bound = ok(
        await bind(
            c,
            owner,
            upstream["id"],
            {"kind": "bearer", "secret_ref": f"development:{secret_path}#token"},
        )
    )
    assert bound["secret_ref"] == f"development:{secret_path}#token"
    current = ok(await c.call(owner, "GET", f"/api/v1/upstream-servers/{upstream['id']}"))
    assert current["credential_configured"] is True
    ok(
        await c.call(
            owner,
            "POST",
            f"/api/v1/upstream-servers/{upstream['id']}/enable",
            json={"reason": "go"},
            if_match=f'"{current["revision"]}"',
        )
    )
    # Discovery itself needs the credential: the upstream rejects anonymous calls.
    await discover(env, owner, upstream["id"])
    proposal = await latest_proposal(env, owner, upstream["id"])
    tool_name = f"billing.read_{uuid.uuid4().hex[:6]}"
    tool = ok(
        await c.call(
            owner,
            "POST",
            "/api/v1/tools",
            json={
                "upstream_server_id": upstream["id"],
                "upstream_name": "invoice_read",
                "public_name": tool_name,
                "reason": "expose",
            },
        ),
        201,
    )
    version = await propose(env, owner, tool["id"], proposal)
    await approve_and_activate(env, operator, tool["id"], version)
    agent = ok(await c.call(owner, "POST", "/api/v1/agents", json={"name": "bot"}), 201)
    credential = ok(
        await c.call(owner, "POST", f"/api/v1/agents/{agent['id']}/credentials", json={}), 201
    )
    ok(await c.call(owner, "POST", f"/api/v1/agents/{agent['id']}/activate"))
    ok(
        await c.call(
            owner,
            "POST",
            f"/api/v1/agents/{agent['id']}/grants",
            json={
                "permission_code": "tool.invoke",
                "resource_type": "invoice",
                "effect": "allow",
                "resource_ids": ["inv-1"],
                "reason": "grant",
            },
        ),
        201,
    )
    return Setup(
        owner, operator, upstream["id"], tool_name, credential["client_secret"], secret_path
    )


async def invoke(c: CredEnv, s: Setup) -> Any:
    async with mcp_client(c.env.mcp_url, s.agent_token) as client:
        result = await client.call_tool(s.tool_name, {"invoice_id": "inv-1"})
    c.responses.append(json.dumps(result.model_dump(mode="json")))
    return result


async def audit_texts(c: CredEnv) -> list[str]:
    async with c.env.sessions() as session:
        rows = await session.execute(
            text(
                "SELECT row_to_json(a)::text FROM audit_events a UNION ALL "
                "SELECT row_to_json(u)::text FROM upstream_credentials u UNION ALL "
                "SELECT row_to_json(s)::text FROM upstream_servers s"
            )
        )
        return [row[0] for row in rows.all()]


def upstream_saw(c: CredEnv, value: str) -> int:
    return sum(
        1
        for headers in c.env.upstream.request_headers
        if headers.get("authorization") == f"Bearer {value}"
    )


# ---------------------------------------------------------------------------


async def test_credential_is_injected_and_never_leaks(cenv):
    s = await setup_protected_tool(cenv)
    result = await invoke(cenv, s)
    assert result.is_error is False
    assert upstream_saw(cenv, CANARY) >= 1
    assert cenv.env.upstream.unauthorized == 0
    # Agent credentials are never forwarded either (I-6).
    assert all(s.agent_token not in str(h) for h in cenv.env.upstream.request_headers)

    # Rotate (new reference, new value), then revoke: still nothing leaks.
    cenv.store(f"{s.secret_path}#token2", CANARY_2)
    cenv.env.upstream.required_authorization = f"Bearer {CANARY_2}"
    ok(
        await bind(
            cenv,
            s.owner,
            s.upstream_id,
            {"kind": "bearer", "secret_ref": f"development:{s.secret_path}#token2"},
        )
    )
    assert (await invoke(cenv, s)).is_error is False
    current = ok(await cenv.call(s.owner, "GET", f"/api/v1/upstream-servers/{s.upstream_id}"))
    ok(
        await cenv.call(
            s.owner,
            "DELETE",
            f"/api/v1/upstream-servers/{s.upstream_id}/credential",
            json={"reason": "offboard"},
            if_match=f'"{current["revision"]}"',
        )
    )
    assert (await invoke(cenv, s)).is_error is True

    sinks = {
        "logs": cenv.log.lines,
        "audit and database rows": await audit_texts(cenv),
        "API responses and tool results": cenv.responses,
    }
    assert cenv.log.lines, "the leak recorder captured no logs"
    for sink, lines in sinks.items():
        for secret in (CANARY, CANARY_2):
            leaked = [line for line in lines if secret in line]
            assert leaked == [], f"secret leaked into {sink}: {leaked[:1]}"


async def test_revocation_applies_to_the_next_call(cenv):
    s = await setup_protected_tool(cenv)
    assert (await invoke(cenv, s)).is_error is False
    before = upstream_saw(cenv, CANARY)
    current = ok(await cenv.call(s.owner, "GET", f"/api/v1/upstream-servers/{s.upstream_id}"))
    revoked = ok(
        await cenv.call(
            s.owner,
            "DELETE",
            f"/api/v1/upstream-servers/{s.upstream_id}/credential",
            json={"reason": "compromised"},
            if_match=f'"{current["revision"]}"',
        )
    )
    assert revoked["status"] == "revoked" and revoked["revoked_reason"] == "REVOKED"
    assert (await invoke(cenv, s)).is_error is True
    assert upstream_saw(cenv, CANARY) == before  # the revoked secret was never sent again
    missing = await cenv.call(
        s.owner, "GET", f"/api/v1/upstream-servers/{s.upstream_id}/credential"
    )
    assert missing.status_code == 404


async def test_secret_provider_outage_fails_closed_without_dispatch(cenv):
    s = await setup_protected_tool(cenv)
    calls = cenv.env.upstream.calls
    cenv.secrets.unlink()  # the provider becomes unavailable
    result = await invoke(cenv, s)
    assert result.is_error is True
    assert "upstream tool was not called" in result.content[0].text
    assert cenv.env.upstream.calls == calls
    async with cenv.env.sessions() as session:
        reason = (
            await session.execute(
                text(
                    "SELECT reason_code FROM audit_events WHERE event_type = 'tool.execution' "
                    "ORDER BY occurred_at DESC LIMIT 1"
                )
            )
        ).scalar_one()
    assert reason == "SECRET_PROVIDER_UNAVAILABLE"
    ready = (await cenv.env.http.get(f"{cenv.env.base}/health/ready")).json()
    assert ready["status"] == "degraded"
    assert ready["dependencies"]["secret_provider"] == "unavailable"


async def test_binding_validates_scope_and_resolvability(cenv):
    env = cenv.env
    organization_id = await env.organization()
    owner = await env.admin(organization_id, "owner")
    upstream = ok(
        await cenv.call(
            owner,
            "POST",
            "/api/v1/upstream-servers",
            json={"name": "u", "endpoint_url": env.upstream.endpoint, "reason": "x"},
        ),
        201,
    )
    other_tenant = await bind(
        cenv,
        owner,
        upstream["id"],
        {"kind": "bearer", "secret_ref": f"development:asg/{uuid.uuid4()}/billing#token"},
    )
    assert other_tenant.status_code == 422
    assert other_tenant.json()["detail"]["code"] == "SECRET_REFERENCE_OUT_OF_TENANT_SCOPE"
    missing = await bind(
        cenv,
        owner,
        upstream["id"],
        {"kind": "bearer", "secret_ref": f"development:asg/{organization_id}/nothing#token"},
    )
    assert missing.status_code == 422
    assert missing.json()["detail"] == {
        "code": "CREDENTIAL_UNRESOLVABLE",
        "reason_code": "SECRET_NOT_FOUND",
    }
    bad_header = await bind(
        cenv,
        owner,
        upstream["id"],
        {
            "kind": "header",
            "header_name": "Host",
            "secret_ref": f"development:asg/{organization_id}/x#k",
        },
    )
    assert bad_header.status_code == 422
    no_if_match = await cenv.call(
        owner,
        "PUT",
        f"/api/v1/upstream-servers/{upstream['id']}/credential",
        json={
            "kind": "bearer",
            "reason": "x",
            "secret_ref": f"development:asg/{organization_id}/x#k",
        },
    )
    assert no_if_match.status_code == 428


async def test_endpoint_change_revokes_the_binding(cenv):
    s = await setup_protected_tool(cenv)
    current = ok(await cenv.call(s.owner, "GET", f"/api/v1/upstream-servers/{s.upstream_id}"))
    disabled = ok(
        await cenv.call(
            s.owner,
            "POST",
            f"/api/v1/upstream-servers/{s.upstream_id}/disable",
            json={"reason": "move"},
            if_match=f'"{current["revision"]}"',
        )
    )
    ok(
        await cenv.call(
            s.owner,
            "PATCH",
            f"/api/v1/upstream-servers/{s.upstream_id}",
            json={"endpoint_url": cenv.env.upstream.endpoint + "/v2", "reason": "move"},
            if_match=f'"{disabled["revision"]}"',
        )
    )
    gone = await cenv.call(s.owner, "GET", f"/api/v1/upstream-servers/{s.upstream_id}/credential")
    assert gone.status_code == 404
    async with cenv.env.sessions() as session:
        reason = (
            await session.execute(
                text(
                    "SELECT revoked_reason FROM upstream_credentials WHERE upstream_server_id = :u"
                ),
                {"u": uuid.UUID(s.upstream_id)},
            )
        ).scalar_one()
    assert reason == "ENDPOINT_CHANGED"


async def test_role_and_tenant_checks_on_credential_routes(cenv):
    s = await setup_protected_tool(cenv)
    auditor = await cenv.env.admin(s.owner.organization_id, "auditor")
    path = f"/api/v1/upstream-servers/{s.upstream_id}/credential"
    assert (await cenv.call(auditor, "GET", path)).status_code == 200
    for admin in (auditor, s.operator):
        for method, body in (
            ("PUT", {"kind": "bearer", "secret_ref": "development:asg/x/y#z", "reason": "x"}),
            ("DELETE", {"reason": "x"}),
        ):
            response = await cenv.call(admin, method, path, json=body, if_match='"1"')
            assert response.status_code == 403, (admin, method)
    other = await cenv.env.admin(await cenv.env.organization(), "owner")
    assert (await cenv.call(other, "GET", path)).status_code == 404


async def test_bindings_are_immutable_in_the_database(cenv):
    s = await setup_protected_tool(cenv)
    async with cenv.env.sessions() as session:
        for statement in (
            "UPDATE upstream_credentials SET secret_ref = 'development:asg/x/y#z' "
            "WHERE upstream_server_id = :u",
            "UPDATE upstream_credentials SET destination = 'https://evil.example:443' "
            "WHERE upstream_server_id = :u",
            "DELETE FROM upstream_credentials WHERE upstream_server_id = :u",
        ):
            with pytest.raises(Exception, match="immutable|cannot be deleted"):
                await session.execute(text(statement), {"u": uuid.UUID(s.upstream_id)})
            await session.rollback()
