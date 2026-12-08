"""Shared helpers for the development-only local stack and walkthrough.

Nothing in ``dev/`` is part of the application or its Docker image. It exists
so a developer can exercise the control plane by hand without a real identity
provider. It refuses to run against anything but a loopback database.
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

GATEWAY_PORT = int(os.environ.get("ASG_DEV_GATEWAY_PORT", "8100"))
IDP_PORT = int(os.environ.get("ASG_DEV_IDP_PORT", "9400"))
UPSTREAM_PORT = int(os.environ.get("ASG_DEV_UPSTREAM_PORT", "9500"))
GATEWAY = f"http://127.0.0.1:{GATEWAY_PORT}"
IDP = f"http://127.0.0.1:{IDP_PORT}"
UPSTREAM = f"http://127.0.0.1:{UPSTREAM_PORT}"
AUDIENCE = "asg-dev-admin"
ENV_FILE = ROOT / "dev" / ".env.local-stack"
# Development secret provider file (git-ignored via the .env.* rule).
SECRETS_FILE = ROOT / "dev" / ".env.dev-secrets.json"
ROLES = ("owner", "operator", "auditor")


def database_url() -> str:
    """The dev database URL; only loopback hosts are accepted."""
    url = os.environ.get("ASG_DEV_DATABASE_URL")
    if not url:
        raise SystemExit(
            "Set ASG_DEV_DATABASE_URL to a disposable local database, e.g.\n"
            "  docker run -d --name asg-dev-pg -e POSTGRES_USER=asg "
            "-e POSTGRES_PASSWORD=devpw -e POSTGRES_DB=asg_dev "
            "-p 127.0.0.1:55433:5432 postgres:17.6-alpine\n"
            "  export ASG_DEV_DATABASE_URL="
            "'postgresql+asyncpg://asg:devpw@127.0.0.1:55433/asg_dev'"
        )
    if urlsplit(url).hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("ASG_DEV_DATABASE_URL must point at a loopback (local) database")
    return url


def subject(role: str, organization_id: uuid.UUID) -> str:
    return f"dev-{role}-{organization_id.hex[:12]}"


async def bootstrap_organization(name: str) -> tuple[uuid.UUID, dict[str, str]]:
    """Create an organization with one admin per role; return (org id, role -> subject)."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.database.models import AdminMembership, AdminUser, AuditEvent, Organization

    engine = create_async_engine(database_url())
    try:
        async with async_sessionmaker(engine, expire_on_commit=False)() as session, session.begin():
            organization = Organization(
                id=uuid.uuid4(), name=name, slug=f"dev-{uuid.uuid4().hex[:12]}", status="active"
            )
            session.add(organization)
            await session.flush()
            subjects: dict[str, str] = {}
            for role in ROLES:
                sub = subject(role, organization.id)
                user = AdminUser(id=uuid.uuid4(), external_subject=f"{IDP}|{sub}", status="active")
                session.add(user)
                await session.flush()
                session.add(
                    AdminMembership(
                        id=uuid.uuid4(),
                        organization_id=organization.id,
                        admin_user_id=user.id,
                        role=role,
                        status="active",
                    )
                )
                subjects[role] = sub
            session.add(
                AuditEvent(
                    organization_id=organization.id,
                    actor_type="system",
                    event_type="organization.bootstrapped",
                    outcome="success",
                    correlation_id=uuid.uuid4(),
                    metadata_json={"source": "dev/local_stack (development only)"},
                )
            )
        return organization.id, subjects
    finally:
        await engine.dispose()
