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
from app.database.models import UpstreamCredential, UpstreamServer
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
from app.mcp_gateway.destinations import DestinationError, parse_endpoint
from app.mcp_gateway.upstream import DestinationPolicy, UpstreamEndpointError
from app.schemas.governance import (
    CredentialBind,
    CredentialRead,
    Reason,
    UpstreamCreate,
    UpstreamRead,
    UpstreamUpdate,
)
from app.upstream_secrets.providers import SecretError, parse_secret_ref, require_tenant_scope
from app.upstream_secrets.resolver import CredentialResolver, validate_header_name

router = APIRouter(prefix="/api/v1/upstream-servers", tags=["upstreams"])


def snapshot(upstream: UpstreamServer) -> dict[str, Any]:
    return {
        "name": upstream.name,
        "transport": upstream.transport,
        "endpoint_url": upstream.endpoint_url,
        "status": upstream.status,
    }


async def active_credential(
    session: AsyncSession, upstream: UpstreamServer, *, for_update: bool = False
) -> UpstreamCredential | None:
    statement = select(UpstreamCredential).where(
        UpstreamCredential.organization_id == upstream.organization_id,
        UpstreamCredential.upstream_server_id == upstream.id,
        UpstreamCredential.status == "active",
    )
    if for_update:
        statement = statement.with_for_update()
    credential: UpstreamCredential | None = await session.scalar(statement)
    return credential


async def present(
    session: AsyncSession, upstream: UpstreamServer, response: Response | None = None
) -> dict[str, Any]:
    if response is not None:
        response.headers["ETag"] = etag(upstream.revision)
    data = UpstreamRead.model_validate(upstream).model_dump(mode="json")
    data["credential_configured"] = await active_credential(session, upstream) is not None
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
    return {"data": await present(session, upstream, response)}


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
    items = [await present(session, row) for row in rows.all()]
    return {"data": {"items": items, "next_cursor": None}}


@router.get("/{upstream_id}")
async def get_upstream(
    upstream_id: uuid.UUID,
    response: Response,
    principal: AdminPrincipal = Depends(require_admin_roles(*READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    upstream = await load_upstream(session, principal, upstream_id)
    return {"data": await present(session, upstream, response)}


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
    endpoint_changed = (
        "endpoint_url" in changes and changes["endpoint_url"] != upstream.endpoint_url
    )
    for key, value in changes.items():
        setattr(upstream, key, value)
    upstream.revision += 1
    if endpoint_changed:
        # A credential is bound to the destination it was issued for; it is
        # never carried to a new endpoint.
        await _revoke_credential(
            session, request, principal, upstream, "ENDPOINT_CHANGED", payload.reason
        )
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
    return {"data": await present(session, upstream, response)}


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
        await _revoke_credential(
            session, request, principal, upstream, "UPSTREAM_REVOKED", payload.reason
        )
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
    return {"data": await present(session, upstream, response)}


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


# --- Upstream credentials (Milestone 8, ADR 0011) ------------------------------


def _credential_snapshot(credential: UpstreamCredential) -> dict[str, Any]:
    return {
        "kind": credential.kind,
        "secret_ref": credential.secret_ref,
        "header_name": credential.header_name,
        "oauth_token_url": credential.oauth_token_url,
        "oauth_client_id": credential.oauth_client_id,
        "destination": credential.destination,
        "status": credential.status,
    }


def _resolver(request: Request, settings: Settings) -> CredentialResolver:
    resolver = getattr(request.app.state, "credential_resolver", None)
    return resolver if isinstance(resolver, CredentialResolver) else CredentialResolver(settings)


async def _revoke_credential(
    session: AsyncSession,
    request: Request,
    principal: AdminPrincipal,
    upstream: UpstreamServer,
    reason_code: str,
    reason: str,
) -> UpstreamCredential | None:
    credential = await active_credential(session, upstream, for_update=True)
    if credential is None:
        return None
    before = _credential_snapshot(credential)
    credential.status = "revoked"
    credential.revoked_at = datetime.now(UTC)
    credential.revoked_reason = reason_code
    resolver = getattr(request.app.state, "credential_resolver", None)
    if isinstance(resolver, CredentialResolver):
        resolver.invalidate(credential)
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="upstream.credential.revoked",
        reason=reason,
        resource_kind="upstream_credential",
        resource_id=credential.id,
        before=before,
        after=_credential_snapshot(credential),
        reason_code=reason_code,
        extra={"upstream_server_id": str(upstream.id)},
    )
    await session.flush()
    return credential


@router.get("/{upstream_id}/credential")
async def get_credential(
    upstream_id: uuid.UUID,
    principal: AdminPrincipal = Depends(require_admin_roles(*READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Binding metadata only. Secret values are never returned by any API."""
    upstream = await load_upstream(session, principal, upstream_id)
    credential = await active_credential(session, upstream)
    if credential is None:
        raise not_found("CREDENTIAL_NOT_CONFIGURED")
    return {"data": CredentialRead.model_validate(credential).model_dump(mode="json")}


@router.put("/{upstream_id}/credential")
async def bind_credential(
    upstream_id: uuid.UUID,
    payload: CredentialBind,
    request: Request,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    principal: AdminPrincipal = Depends(require_admin_roles(*MANAGE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Bind or rotate the upstream's credential (a reference, never a value).

    The reference must be inside the tenant's secret scope and must resolve
    now; an OAuth binding must also obtain a token now. Rotation revokes the
    previous binding in the same transaction.
    """
    upstream = await load_upstream(session, principal, upstream_id, for_update=True)
    require_revision(if_match, upstream.revision)
    if upstream.status == "revoked" or not upstream.endpoint_url:
        raise GovernanceError(409, "UPSTREAM_REVOKED")
    try:
        destination = parse_endpoint(upstream.endpoint_url)
        ref = parse_secret_ref(payload.secret_ref)
        require_tenant_scope(ref, principal.organization_id, settings.secret_path_prefix)
        header_name = (
            validate_header_name(payload.header_name)
            if payload.kind == "header" and payload.header_name is not None
            else None
        )
    except DestinationError:
        raise GovernanceError(409, "UPSTREAM_ENDPOINT_INVALID") from None
    except SecretError as exc:
        raise GovernanceError(422, exc.reason_code) from None
    if payload.kind == "header" and header_name is None:
        raise GovernanceError(422, "CREDENTIAL_HEADER_NAME_REQUIRED")
    if (payload.kind == "oauth2_client_credentials") != (payload.oauth is not None):
        raise GovernanceError(422, "OAUTH_SETTINGS_REQUIRED_FOR_OAUTH_KIND_ONLY")
    if payload.oauth is not None:
        validate_destination(payload.oauth.token_url, settings)

    previous = await active_credential(session, upstream, for_update=True)
    credential = UpstreamCredential(
        id=uuid.uuid4(),
        organization_id=principal.organization_id,
        upstream_server_id=upstream.id,
        kind=payload.kind,
        secret_ref=str(ref),
        header_name=header_name,
        oauth_token_url=payload.oauth.token_url if payload.oauth else None,
        oauth_client_id=payload.oauth.client_id if payload.oauth else None,
        oauth_scope=payload.oauth.scope if payload.oauth else None,
        oauth_resource=payload.oauth.resource if payload.oauth else None,
        oauth_client_auth=payload.oauth.client_auth if payload.oauth else None,
        destination=str(destination),
        status="active",
        rotated_from_id=previous.id if previous is not None else None,
        created_by_admin_membership_id=principal.membership_id,
    )
    resolver = _resolver(request, settings)
    try:
        # Prove it works before saving: resolves the secret (and a token for OAuth).
        await resolver.resolve(credential, destination)
    except SecretError as exc:
        raise GovernanceError(422, "CREDENTIAL_UNRESOLVABLE", reason_code=exc.reason_code) from None
    if previous is not None:
        await _revoke_credential(session, request, principal, upstream, "ROTATED", payload.reason)
    session.add(credential)
    upstream.revision += 1
    await session.flush()
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="upstream.credential.rotated" if previous else "upstream.credential.bound",
        reason=payload.reason,
        resource_kind="upstream_credential",
        resource_id=credential.id,
        before=_credential_snapshot(previous) if previous else None,
        after=_credential_snapshot(credential),
        extra={"upstream_server_id": str(upstream.id)},
    )
    await session.commit()
    await session.refresh(credential)
    await session.refresh(upstream)
    response.headers["ETag"] = etag(upstream.revision)
    return {"data": CredentialRead.model_validate(credential).model_dump(mode="json")}


@router.delete("/{upstream_id}/credential")
async def revoke_credential(
    upstream_id: uuid.UUID,
    payload: Reason,
    request: Request,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    principal: AdminPrincipal = Depends(require_admin_roles(*MANAGE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Revoke immediately: the next call to this upstream fails closed."""
    upstream = await load_upstream(session, principal, upstream_id, for_update=True)
    require_revision(if_match, upstream.revision)
    credential = await _revoke_credential(
        session, request, principal, upstream, "REVOKED", payload.reason
    )
    if credential is None:
        raise not_found("CREDENTIAL_NOT_CONFIGURED")
    upstream.revision += 1
    await session.commit()
    await session.refresh(credential)
    await session.refresh(upstream)
    response.headers["ETag"] = etag(upstream.revision)
    return {"data": CredentialRead.model_validate(credential).model_dump(mode="json")}
