"""Opt-in PostgreSQL migration and integrity tests.

Set ASG_TEST_DATABASE_URL to a dedicated disposable PostgreSQL database before
running this module. The test suite applies Alembic migrations to that database.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator
from datetime import UTC
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

TEST_DATABASE_URL = os.getenv("ASG_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="set ASG_TEST_DATABASE_URL to a dedicated PostgreSQL test database",
)

PROJECT_ROOT = Path(__file__).parents[2]


@pytest.fixture(scope="module", autouse=True)
def apply_migrations() -> None:
    assert TEST_DATABASE_URL is not None
    environment = os.environ.copy()
    environment["DATABASE_URL"] = TEST_DATABASE_URL
    environment["PYTHONPATH"] = str(PROJECT_ROOT / "backend")
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=PROJECT_ROOT,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    assert TEST_DATABASE_URL is not None
    database_engine = create_async_engine(TEST_DATABASE_URL, pool_pre_ping=True)
    try:
        yield database_engine
    finally:
        await database_engine.dispose()


@pytest.mark.asyncio
async def test_cross_tenant_agent_role_reference_is_rejected(engine: AsyncEngine) -> None:
    organization_a = uuid.uuid4()
    organization_b = uuid.uuid4()
    agent_id = uuid.uuid4()
    role_id = uuid.uuid4()

    async with engine.connect() as connection:
        transaction = await connection.begin()
        try:
            await connection.execute(
                text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
                [
                    {
                        "id": organization_a,
                        "name": "Tenant A",
                        "slug": f"tenant-a-{organization_a}",
                    },
                    {
                        "id": organization_b,
                        "name": "Tenant B",
                        "slug": f"tenant-b-{organization_b}",
                    },
                ],
            )
            await connection.execute(
                text(
                    "INSERT INTO agents (id, organization_id, name) VALUES (:id, :org, 'agent-a')"
                ),
                {"id": agent_id, "org": organization_a},
            )
            await connection.execute(
                text("INSERT INTO roles (id, organization_id, name) VALUES (:id, :org, 'role-b')"),
                {"id": role_id, "org": organization_b},
            )
            with pytest.raises(DBAPIError):
                await connection.execute(
                    text(
                        "INSERT INTO agent_role_assignments "
                        "(id, organization_id, agent_id, role_id) "
                        "VALUES (:id, :org, :agent, :role)"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "org": organization_a,
                        "agent": agent_id,
                        "role": role_id,
                    },
                )
        finally:
            await transaction.rollback()


@pytest.mark.asyncio
async def test_cross_tenant_tool_upstream_reference_is_rejected(engine: AsyncEngine) -> None:
    organization_a = uuid.uuid4()
    organization_b = uuid.uuid4()
    upstream_id = uuid.uuid4()

    async with engine.connect() as connection:
        transaction = await connection.begin()
        try:
            await connection.execute(
                text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
                [
                    {
                        "id": organization_a,
                        "name": "Tenant A",
                        "slug": f"tenant-a-{organization_a}",
                    },
                    {
                        "id": organization_b,
                        "name": "Tenant B",
                        "slug": f"tenant-b-{organization_b}",
                    },
                ],
            )
            await connection.execute(
                text(
                    "INSERT INTO upstream_servers "
                    "(id, organization_id, name, transport, endpoint_url) "
                    "VALUES (:id, :org, 'upstream-b', 'streamable_http', 'https://example.invalid/mcp')"
                ),
                {"id": upstream_id, "org": organization_b},
            )
            with pytest.raises(DBAPIError):
                await connection.execute(
                    text(
                        "INSERT INTO tools "
                        "(id, organization_id, upstream_server_id, public_name, upstream_name, input_schema) "
                        "VALUES (:id, :org, :upstream, 'tool-a', 'tool-b', '{}'::jsonb)"
                    ),
                    {"id": uuid.uuid4(), "org": organization_a, "upstream": upstream_id},
                )
        finally:
            await transaction.rollback()


@pytest.mark.asyncio
async def test_audit_events_reject_update_delete_and_truncate(engine: AsyncEngine) -> None:
    event_id = uuid.uuid4()
    async with engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO audit_events "
                "(id, actor_type, event_type, outcome, correlation_id) "
                "VALUES (:id, 'anonymous', 'authentication.failure', 'denied', :correlation)"
            ),
            {"id": event_id, "correlation": uuid.uuid4()},
        )

    statements = (
        (text("UPDATE audit_events SET event_type = 'tampered' WHERE id = :id"), {"id": event_id}),
        (text("DELETE FROM audit_events WHERE id = :id"), {"id": event_id}),
        (text("TRUNCATE TABLE audit_events"), {}),
    )
    for statement, parameters in statements:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            with pytest.raises(DBAPIError):
                await connection.execute(statement, parameters)
            await transaction.rollback()


@pytest.mark.asyncio
async def test_agent_credential_authentication_and_revocation_are_live(engine: AsyncEngine) -> None:
    from datetime import datetime, timedelta

    from fastapi import HTTPException
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.database.models import Agent
    from app.services.credentials import authenticate_agent_token, issue_credential

    organization_id = uuid.uuid4()
    agent_id = uuid.uuid4()
    async with engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO organizations (id, name, slug) VALUES (:id, 'Credential Tenant', :slug)"
            ),
            {"id": organization_id, "slug": f"credential-tenant-{organization_id}"},
        )
        await connection.execute(
            text(
                "INSERT INTO agents (id, organization_id, name, status) VALUES (:id, :org, 'credential-agent', 'active')"
            ),
            {"id": agent_id, "org": organization_id},
        )

    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        agent = await session.get(Agent, agent_id)
        assert agent is not None
        credential, token = await issue_credential(
            session,
            organization_id=organization_id,
            agent=agent,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        await session.commit()
        principal = await authenticate_agent_token(session, token)
        assert principal.agent_id == agent_id
        assert principal.organization_id == organization_id
        credential.status = "revoked"
        credential.revoked_at = datetime.now(UTC)
        await session.commit()
        with pytest.raises(HTTPException) as exc:
            await authenticate_agent_token(session, token)
        assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_agent_credential_overlap_deadline_is_enforced(engine: AsyncEngine) -> None:
    from datetime import datetime, timedelta

    from fastapi import HTTPException
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.database.models import Agent
    from app.services.credentials import authenticate_agent_token, issue_credential

    organization_id = uuid.uuid4()
    agent_id = uuid.uuid4()
    async with engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO organizations (id, name, slug) VALUES (:id, 'Overlap Tenant', :slug)"
            ),
            {"id": organization_id, "slug": f"overlap-tenant-{organization_id}"},
        )
        await connection.execute(
            text(
                "INSERT INTO agents (id, organization_id, name, status) VALUES (:id, :org, 'overlap-agent', 'active')"
            ),
            {"id": agent_id, "org": organization_id},
        )

    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        agent = await session.get(Agent, agent_id)
        assert agent is not None
        credential, token = await issue_credential(
            session,
            organization_id=organization_id,
            agent=agent,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        credential.revokes_at = datetime.now(UTC) - timedelta(seconds=1)
        await session.commit()
        with pytest.raises(HTTPException) as exc:
            await authenticate_agent_token(session, token)
        assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_tenant_scoped_repository_hides_other_organization_agent(engine: AsyncEngine) -> None:
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.auth.principals import AdminPrincipal
    from app.database.models import Agent
    from app.repositories.tenant import TenantScopedRepository

    organization_a = uuid.uuid4()
    organization_b = uuid.uuid4()
    agent_b = uuid.uuid4()
    async with engine.begin() as connection:
        await connection.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, 'Repo Tenant A', :slug)"),
            {"id": organization_a, "slug": f"repo-tenant-a-{organization_a}"},
        )
        await connection.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, 'Repo Tenant B', :slug)"),
            {"id": organization_b, "slug": f"repo-tenant-b-{organization_b}"},
        )
        await connection.execute(
            text(
                "INSERT INTO agents (id, organization_id, name) VALUES (:id, :org, 'tenant-b-agent')"
            ),
            {"id": agent_b, "org": organization_b},
        )

    principal_a = AdminPrincipal(
        admin_user_id=uuid.uuid4(),
        membership_id=uuid.uuid4(),
        organization_id=organization_a,
        role="admin",
        issuer="https://issuer.example",
        subject="tenant-a-admin",
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        repository = TenantScopedRepository(session, principal_a, Agent)
        assert await repository.get_by_id(agent_b) is None
        assert await repository.list(limit=50) == []


@pytest.mark.asyncio
async def test_tenant_scoped_repository_rejects_cross_tenant_insert(engine: AsyncEngine) -> None:
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.auth.principals import AgentPrincipal
    from app.database.models import Agent
    from app.repositories.tenant import TenantScopedRepository

    organization_a = uuid.uuid4()
    organization_b = uuid.uuid4()
    async with engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO organizations (id, name, slug) VALUES (:id, 'Insert Tenant A', :slug)"
            ),
            {"id": organization_a, "slug": f"insert-tenant-a-{organization_a}"},
        )
        await connection.execute(
            text(
                "INSERT INTO organizations (id, name, slug) VALUES (:id, 'Insert Tenant B', :slug)"
            ),
            {"id": organization_b, "slug": f"insert-tenant-b-{organization_b}"},
        )

    principal = AgentPrincipal(organization_a, uuid.uuid4(), uuid.uuid4())
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        repository = TenantScopedRepository(session, principal, Agent)
        with pytest.raises(ValueError, match="does not match authenticated tenant"):
            await repository.add(Agent(organization_id=organization_b, name="cross-tenant"))
