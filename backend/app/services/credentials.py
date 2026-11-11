from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principals import AgentPrincipal
from app.database.models import Agent, AgentCredential, Organization

_TOKEN_PREFIX = "asg_live_"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _new_secret() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


async def issue_credential(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    agent: Agent,
    expires_at: datetime | None,
) -> tuple[AgentCredential, str]:
    now = datetime.now(UTC)
    if expires_at is None:
        expires_at = now + timedelta(days=90)
    if expires_at.tzinfo is None or expires_at <= now:
        raise HTTPException(status_code=422, detail={"code": "INVALID_CREDENTIAL_EXPIRY"})
    credential_id = uuid.uuid4()
    secret = _new_secret()
    client_id = str(credential_id)
    token = f"{_TOKEN_PREFIX}{client_id}.{secret}"
    credential = AgentCredential(
        id=credential_id,
        organization_id=organization_id,
        agent_id=agent.id,
        credential_type="opaque_secret",
        credential_fingerprint=_digest(token),
        secret_hash=_digest(secret),
        status="active",
        expires_at=expires_at,
    )
    session.add(credential)
    await session.flush()
    return credential, token


async def authenticate_agent_token(session: AsyncSession, token: str) -> AgentPrincipal:
    """Verify opaque machine credential and re-check authoritative status on every request."""
    generic_error = HTTPException(
        status_code=401,
        detail={"code": "INVALID_AGENT_CREDENTIAL"},
        headers={"WWW-Authenticate": "Bearer"},
    )
    if len(token) > 512 or not token.startswith(_TOKEN_PREFIX):
        raise generic_error
    try:
        client_id, secret = token[len(_TOKEN_PREFIX) :].split(".", 1)
        credential_id = uuid.UUID(client_id)
        if len(secret) < 40:
            raise ValueError("invalid secret")
    except (ValueError, AttributeError):
        raise generic_error from None

    result = await session.execute(
        select(AgentCredential, Agent, Organization)
        .join(
            Agent,
            (Agent.id == AgentCredential.agent_id)
            & (Agent.organization_id == AgentCredential.organization_id),
        )
        .join(Organization, Organization.id == Agent.organization_id)
        .where(AgentCredential.id == credential_id)
    )
    row = result.one_or_none()
    if row is None:
        raise generic_error
    credential, agent, organization = row
    now = datetime.now(UTC)
    valid = (
        credential.credential_type == "opaque_secret"
        and credential.status == "active"
        and (credential.expires_at is None or credential.expires_at > now)
        and (credential.revokes_at is None or credential.revokes_at > now)
        and agent.status == "active"
        and organization.status == "active"
        and hmac.compare_digest(credential.secret_hash or "", _digest(secret))
    )
    if not valid:
        raise generic_error
    await session.execute(
        update(AgentCredential).where(AgentCredential.id == credential.id).values(last_used_at=now)
    )
    await session.commit()
    return AgentPrincipal(
        organization_id=agent.organization_id,
        agent_id=agent.id,
        credential_id=credential.id,
        authenticated_at=now,
    )
