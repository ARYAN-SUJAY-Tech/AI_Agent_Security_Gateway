"""Upstream server registry (WP7.1).

Organization-scoped CRUD and lifecycle for upstream MCP servers. Destinations
are validated against the gateway destination policy (ADR 0007) when written
and again at connect time. Updates use optimistic concurrency (If-Match).
An endpoint can only be changed while the upstream is disabled, so where a
live tool executes never changes underneath it. Revocation is terminal.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.admin import require_admin_roles
from app.auth.principals import AdminPrincipal
from app.core.config import Settings, get_settings
from app.database.models import UpstreamServer
from app.database.session import get_db_session
from app.governance.common import (
    APPROVE_ROLES,
    MANAGE_ROLES,
    READ_ROLES,
    GovernanceError,
    add_governance_event,
    etag,
    not_found,
    require_revision,
)
from app.mcp_gateway.upstream import DestinationPolicy, UpstreamEndpointError
from app.schemas.governance import Reason, UpstreamCreate, UpstreamRead, UpstreamUpdate

router = APIRouter(prefix="/api/v1/upstream-servers", tags=["upstreams"])


def snapshot(upstream: UpstreamServer) -> dict[str, Any]:
    return {
        "name": upstream.name,
        "transport": upstream.transport,
        "endpoint_url": upstream.endpoint_url,
        "status": upstream.status,
        "credential_configured": upstream.credential_secret_ref is not None,
    }


def present(upstream: UpstreamServer, response: Response | None = None) -> dict[str, Any]:
    if response is not None:
        response.headers["ETag"] = etag(upstream.revision)
    data = UpstreamRead.model_validate(upstream).model_dump(mode="json")
    data["credential_configured"] = upstream.credential_secret_ref is not None
    return data


def validate_destination(endpoint_url: str, settings: Settings) -> None:
    try:
        DestinationPolicy(settings).check(endpoint_url)
    except UpstreamEndpointError as exc:
        raise GovernanceError(422, "DESTINATION_REJECTED", reason_code=exc.reason_code) from None


async def load_upstream(
    session: AsyncSession,
    principal: AdminPrincipal,
    upstream_id: uuid.UUID,
    *,
    for_update: bool = False,
) -> UpstreamServer:
    statement = select(UpstreamServer).where(
        UpstreamServer.id == upstream_id,
        UpstreamServer.organization_id == principal.organization_id,
    )
    if for_update:
        statement = statement.with_for_update()
    upstream = await session.scalar(statement)
    if upstream is None:
        raise not_found("UPSTREAM_NOT_FOUND")
    return upstream


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_upstream(
    payload: UpstreamCreate,
    request: Request,
    response: Response,
    principal: AdminPrincipal = Depends(require_admin_roles(*MANAGE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    validate_destination(payload.endpoint_url, settings)
    duplicate = await session.scalar(
        select(UpstreamServer.id).where(
            UpstreamServer.organization_id == principal.organization_id,
            UpstreamServer.name == payload.name,
        )
    )
    if duplicate is not None:
        raise GovernanceError(409, "UPSTREAM_NAME_IN_USE")
    upstream = UpstreamServer(
        id=uuid.uuid4(),
        organization_id=principal.organization_id,
        name=payload.name,
        transport=payload.transport,
        endpoint_url=payload.endpoint_url,
        status="disabled",
        revision=1,
    )
    session.add(upstream)
    await session.flush()
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="upstream.created",
        reason=payload.reason,
        resource_kind="upstream",
        resource_id=upstream.id,
        before=None,
        after=snapshot(upstream),
    )
    await session.commit()
    await session.refresh(upstream)
    return {"data": present(upstream, response)}


@router.get("")
async def list_upstreams(
    principal: AdminPrincipal = Depends(require_admin_roles(*READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rows = await session.scalars(
        select(UpstreamServer)
        .where(UpstreamServer.organization_id == principal.organization_id)
        .order_by(UpstreamServer.name)
        .limit(200)
    )
    return {"data": {"items": [present(row) for row in rows.all()], "next_cursor": None}}


@router.get("/{upstream_id}")
async def get_upstream(
    upstream_id: uuid.UUID,
    response: Response,
    principal: AdminPrincipal = Depends(require_admin_roles(*READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    return {"data": present(await load_upstream(session, principal, upstream_id), response)}


@router.patch("/{upstream_id}")
async def update_upstream(
    upstream_id: uuid.UUID,
    payload: UpstreamUpdate,
    request: Request,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    principal: AdminPrincipal = Depends(require_admin_roles(*MANAGE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    upstream = await load_upstream(session, principal, upstream_id, for_update=True)
    require_revision(if_match, upstream.revision)
    if upstream.status == "revoked":
        raise GovernanceError(409, "UPSTREAM_REVOKED")
    changes = payload.model_dump(exclude_unset=True, exclude={"reason"})
    if not changes:
        raise GovernanceError(422, "EMPTY_UPDATE")
    before = snapshot(upstream)
    if "endpoint_url" in changes and changes["endpoint_url"] != upstream.endpoint_url:
        if upstream.status != "disabled":
            raise GovernanceError(409, "UPSTREAM_MUST_BE_DISABLED")
        validate_destination(changes["endpoint_url"], settings)
    if "name" in changes and changes["name"] != upstream.name:
        duplicate = await session.scalar(
            select(UpstreamServer.id).where(
                UpstreamServer.organization_id == principal.organization_id,
                UpstreamServer.name == changes["name"],
            )
        )
        if duplicate is not None:
            raise GovernanceError(409, "UPSTREAM_NAME_IN_USE")
    for key, value in changes.items():
        setattr(upstream, key, value)
    upstream.revision += 1
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="upstream.updated",
        reason=payload.reason,
        resource_kind="upstream",
        resource_id=upstream.id,
        before=before,
        after=snapshot(upstream),
    )
    await session.commit()
    await session.refresh(upstream)
    return {"data": present(upstream, response)}


async def _transition(
    upstream_id: uuid.UUID,
    payload: Reason,
    request: Request,
    response: Response,
    if_match: str | None,
    principal: AdminPrincipal,
    session: AsyncSession,
    settings: Settings,
    *,
    target: str,
) -> dict[str, Any]:
    upstream = await load_upstream(session, principal, upstream_id, for_update=True)
    require_revision(if_match, upstream.revision)
    if upstream.status == "revoked":
        raise GovernanceError(409, "UPSTREAM_REVOKED")
    if upstream.status == target:
        raise GovernanceError(409, "UPSTREAM_ALREADY_IN_STATE")
    if target == "active":
        if upstream.transport != "streamable_http" or not upstream.endpoint_url:
            raise GovernanceError(409, "UPSTREAM_NOT_ENABLEABLE")
        validate_destination(upstream.endpoint_url, settings)
    before = snapshot(upstream)
    upstream.status = target
    if target == "revoked":
        upstream.revoked_at = datetime.now(UTC)
    upstream.revision += 1
    event = {
        "active": "upstream.enabled",
        "disabled": "upstream.disabled",
        "revoked": "upstream.revoked",
    }
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type=event[target],
        reason=payload.reason,
        resource_kind="upstream",
        resource_id=upstream.id,
        before=before,
        after=snapshot(upstream),
    )
    await session.commit()
    await session.refresh(upstream)
    return {"data": present(upstream, response)}


@router.post("/{upstream_id}/enable")
async def enable_upstream(
    upstream_id: uuid.UUID,
    payload: Reason,
    request: Request,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    principal: AdminPrincipal = Depends(require_admin_roles(*MANAGE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return await _transition(
        upstream_id,
        payload,
        request,
        response,
        if_match,
        principal,
        session,
        settings,
        target="active",
    )


@router.post("/{upstream_id}/disable")
async def disable_upstream(
    upstream_id: uuid.UUID,
    payload: Reason,
    request: Request,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    # Disabling is a restrictive emergency action: tool approvers may take it too.
    principal: AdminPrincipal = Depends(require_admin_roles(*APPROVE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return await _transition(
        upstream_id,
        payload,
        request,
        response,
        if_match,
        principal,
        session,
        settings,
        target="disabled",
    )


@router.post("/{upstream_id}/revoke")
async def revoke_upstream(
    upstream_id: uuid.UUID,
    payload: Reason,
    request: Request,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    principal: AdminPrincipal = Depends(require_admin_roles(*MANAGE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return await _transition(
        upstream_id,
        payload,
        request,
        response,
        if_match,
        principal,
        session,
        settings,
        target="revoked",
    )
