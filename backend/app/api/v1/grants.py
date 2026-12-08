"""Agent permission grants (Milestone 7: onboarding through APIs only).

Grants are resource-scoped (ADR 0005): an allowlist of resource IDs or a
wildcard-free namespace, for one permission and resource type. Revocation
(``DELETE /grants/{grant_id}`` with a JSON ``reason``) sets ``expires_at`` to
now: it takes effect on the next request and keeps the record for audit. Grants are managed by ``owner``/``admin``.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.admin import require_admin_roles
from app.auth.principals import AdminPrincipal
from app.authorization.engine import normalize_namespace
from app.database.models import Agent, AgentPermissionGrant, Permission
from app.database.session import get_db_session
from app.governance.common import (
    MANAGE_ROLES,
    READ_ROLES,
    GovernanceError,
    add_governance_event,
    not_found,
)
from app.schemas.governance import GrantCreate, GrantRead, Reason

router = APIRouter(prefix="/api/v1/agents/{agent_id}/grants", tags=["grants"])


def _snapshot(grant: AgentPermissionGrant) -> dict[str, Any]:
    return {
        "permission_id": str(grant.permission_id),
        "effect": grant.effect,
        "resource_type": grant.resource_type,
        "resource_scope": grant.resource_scope,
        "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
    }


async def _agent(session: AsyncSession, principal: AdminPrincipal, agent_id: uuid.UUID) -> Agent:
    agent = await session.scalar(
        select(Agent).where(
            Agent.id == agent_id, Agent.organization_id == principal.organization_id
        )
    )
    if agent is None:
        raise not_found("AGENT_NOT_FOUND")
    return agent


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_grant(
    agent_id: uuid.UUID,
    payload: GrantCreate,
    request: Request,
    principal: AdminPrincipal = Depends(require_admin_roles(*MANAGE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    agent = await _agent(session, principal, agent_id)
    if agent.status == "revoked":
        raise GovernanceError(409, "AGENT_REVOKED")
    if (payload.resource_ids is None) == (payload.namespace is None):
        raise GovernanceError(422, "EXACTLY_ONE_SCOPE_REQUIRED")
    if payload.namespace is not None:
        normalized = normalize_namespace(payload.namespace)
        if normalized is None:
            raise GovernanceError(422, "INVALID_NAMESPACE")
        scope: dict[str, Any] = {"mode": "namespace", "namespace": normalized}
    else:
        scope = {"mode": "allowlist", "resource_ids": payload.resource_ids}
    permission = await session.scalar(
        select(Permission).where(Permission.code == payload.permission_code)
    )
    if permission is None:
        raise GovernanceError(422, "UNKNOWN_PERMISSION")
    grant = AgentPermissionGrant(
        id=uuid.uuid4(),
        organization_id=principal.organization_id,
        agent_id=agent.id,
        permission_id=permission.id,
        effect=payload.effect,
        resource_type=payload.resource_type,
        resource_scope=scope,
        granted_by_admin_membership_id=principal.membership_id,
        expires_at=payload.expires_at,
    )
    session.add(grant)
    await session.flush()
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="grant.created",
        reason=payload.reason,
        resource_kind="grant",
        resource_id=grant.id,
        after=_snapshot(grant),
        extra={"agent_id": str(agent.id), "permission_code": permission.code},
    )
    await session.commit()
    await session.refresh(grant)
    return {"data": GrantRead.model_validate(grant).model_dump(mode="json")}


@router.get("")
async def list_grants(
    agent_id: uuid.UUID,
    principal: AdminPrincipal = Depends(require_admin_roles(*READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    agent = await _agent(session, principal, agent_id)
    rows = await session.scalars(
        select(AgentPermissionGrant)
        .where(
            AgentPermissionGrant.organization_id == principal.organization_id,
            AgentPermissionGrant.agent_id == agent.id,
        )
        .order_by(AgentPermissionGrant.created_at.desc())
        .limit(200)
    )
    return {
        "data": {
            "items": [GrantRead.model_validate(row).model_dump(mode="json") for row in rows],
            "next_cursor": None,
        }
    }


@router.delete("/{grant_id}")
async def revoke_grant(
    agent_id: uuid.UUID,
    grant_id: uuid.UUID,
    payload: Reason,
    request: Request,
    principal: AdminPrincipal = Depends(require_admin_roles(*MANAGE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    agent = await _agent(session, principal, agent_id)
    grant = await session.scalar(
        select(AgentPermissionGrant)
        .where(
            AgentPermissionGrant.id == grant_id,
            AgentPermissionGrant.agent_id == agent.id,
            AgentPermissionGrant.organization_id == principal.organization_id,
        )
        .with_for_update()
    )
    if grant is None:
        raise not_found("GRANT_NOT_FOUND")
    now = datetime.now(UTC)
    if grant.expires_at is not None and grant.expires_at <= now:
        raise GovernanceError(409, "GRANT_ALREADY_INACTIVE")
    before = _snapshot(grant)
    grant.expires_at = now
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="grant.revoked",
        reason=payload.reason,
        resource_kind="grant",
        resource_id=grant.id,
        before=before,
        after=_snapshot(grant),
        extra={"agent_id": str(agent.id)},
    )
    await session.commit()
    await session.refresh(grant)
    return {"data": GrantRead.model_validate(grant).model_dump(mode="json")}
