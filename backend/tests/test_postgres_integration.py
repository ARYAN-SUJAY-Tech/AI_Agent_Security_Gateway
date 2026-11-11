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
