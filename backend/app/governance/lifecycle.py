"""Tool version lifecycle (WP7.2 approval/pinning, WP7.3 lifecycle).

States: ``proposed → approved → active → deprecated / quarantined → revoked``.
The database trigger ``asg_tool_versions_guard`` enforces the same transitions
and the immutability of the pinned definition, so a bug here cannot skip a
state. Every transition is a conditional update (``WHERE state = <expected>``),
which makes concurrent decisions produce exactly one winner, and is audited
in the same transaction.

Pinning rules:

* a version is created only from a discovered proposal of the tool's own
  upstream and upstream name, and the request must quote its exact digest;
* approval must quote the version's digest again;
* activation requires the version's digest to equal the *latest* definition
  the upstream was observed serving. A changed upstream definition therefore
  can never execute without a new, approved version.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import Request
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principals import AdminPrincipal
from app.core.config import Settings
from app.database.models import (
    Permission,
    Tool,
    ToolPermissionRequirement,
    ToolProposal,
    ToolVersion,
)
from app.governance.common import GovernanceError, add_governance_event, not_found
from app.mcp_gateway.resources import ResourceResolutionError, validate_extraction_rule
from app.mcp_gateway.schemas import ToolSchemaError, validate_schema_definition
from app.schemas.governance import VersionPropose

HIGH_RISK = frozenset({"high", "critical"})


def tool_snapshot(tool: Tool) -> dict[str, Any]:
    return {
        "public_name": tool.public_name,
        "upstream_server_id": str(tool.upstream_server_id),
        "upstream_name": tool.upstream_name,
        "status": tool.status,
        "risk_class": tool.risk_class,
        "timeout_ms": tool.timeout_ms,
        "active_version_id": str(tool.active_version_id) if tool.active_version_id else None,
    }


async def load_tool(
    session: AsyncSession,
    principal: AdminPrincipal,
    tool_id: uuid.UUID,
    *,
    for_update: bool = False,
) -> Tool:
    statement = select(Tool).where(
        Tool.id == tool_id, Tool.organization_id == principal.organization_id
    )
    if for_update:
        statement = statement.with_for_update()
    tool = await session.scalar(statement)
    if tool is None:
        raise not_found("TOOL_NOT_FOUND")
    return tool


async def load_version(
    session: AsyncSession, principal: AdminPrincipal, tool: Tool, version_id: uuid.UUID
) -> ToolVersion:
    version = await session.scalar(
        select(ToolVersion).where(
            ToolVersion.id == version_id,
            ToolVersion.tool_id == tool.id,
            ToolVersion.organization_id == principal.organization_id,
        )
    )
    if version is None:
        raise not_found("TOOL_VERSION_NOT_FOUND")
    return version


async def latest_observed_digest(session: AsyncSession, tool: Tool) -> str | None:
    digest: str | None = await session.scalar(
        select(ToolProposal.definition_digest)
        .where(
            ToolProposal.organization_id == tool.organization_id,
            ToolProposal.upstream_server_id == tool.upstream_server_id,
            ToolProposal.upstream_name == tool.upstream_name,
        )
        .order_by(ToolProposal.last_seen_at.desc(), ToolProposal.first_seen_at.desc())
        .limit(1)
    )
    return digest


async def propose_version(
    session: AsyncSession,
    *,
    request: Request,
    principal: AdminPrincipal,
    tool_id: uuid.UUID,
    payload: VersionPropose,
) -> ToolVersion:
    tool = await load_tool(session, principal, tool_id, for_update=True)
    proposal = await session.scalar(
        select(ToolProposal).where(
            ToolProposal.id == payload.proposal_id,
            ToolProposal.organization_id == principal.organization_id,
        )
    )
    if proposal is None:
        raise not_found("TOOL_PROPOSAL_NOT_FOUND")
    if (
        proposal.upstream_server_id != tool.upstream_server_id
        or proposal.upstream_name != tool.upstream_name
    ):
        raise GovernanceError(409, "PROPOSAL_DOES_NOT_MATCH_TOOL")
    if proposal.status == "rejected":
        raise GovernanceError(409, "PROPOSAL_REJECTED")
    if payload.definition_digest != proposal.definition_digest:
        raise GovernanceError(409, "DIGEST_MISMATCH")

    definition = proposal.definition
    try:
        validate_schema_definition(definition["inputSchema"])
        if definition.get("outputSchema") is not None:
            validate_schema_definition(definition["outputSchema"])
    except (ToolSchemaError, KeyError):
        raise GovernanceError(422, "SCHEMA_REJECTED") from None

    mapping = payload.authorization
    rule: dict[str, Any] = {"operation": mapping.operation}
    if mapping.resource_id_pointer is not None:
        rule["resource_id_pointer"] = mapping.resource_id_pointer
    if mapping.resource_id_argument is not None:
        rule["resource_id_argument"] = mapping.resource_id_argument
    try:
        validate_extraction_rule(rule)
    except ResourceResolutionError as exc:
        raise GovernanceError(422, "INVALID_AUTHORIZATION_MAPPING", detail=str(exc)) from None

    permission = await session.scalar(
        select(Permission).where(Permission.code == mapping.permission_code)
    )
    if permission is None:
        raise GovernanceError(422, "UNKNOWN_PERMISSION")
    requirement = await session.scalar(
        select(ToolPermissionRequirement).where(
            ToolPermissionRequirement.organization_id == principal.organization_id,
            ToolPermissionRequirement.tool_id == tool.id,
            ToolPermissionRequirement.operation == mapping.operation,
        )
    )
    if requirement is None:
        session.add(
            ToolPermissionRequirement(
                id=uuid.uuid4(),
                organization_id=principal.organization_id,
                tool_id=tool.id,
                operation=mapping.operation,
                permission_id=permission.id,
                resource_type=mapping.resource_type,
            )
        )
    elif (
        requirement.permission_id != permission.id
        or requirement.resource_type != mapping.resource_type
    ):
        # Operation names are stable; a new mapping needs a new operation name.
        raise GovernanceError(409, "OPERATION_MAPPING_CONFLICT")

    next_number = (
        await session.scalar(
            select(func.coalesce(func.max(ToolVersion.version_number), 0)).where(
                ToolVersion.organization_id == principal.organization_id,
                ToolVersion.tool_id == tool.id,
            )
        )
        or 0
    ) + 1
    now = datetime.now(UTC)
    version = ToolVersion(
        id=uuid.uuid4(),
        organization_id=principal.organization_id,
        tool_id=tool.id,
        version_number=next_number,
        input_schema=definition["inputSchema"],
        output_schema=definition.get("outputSchema"),
        configuration={"authorization": rule},
        change_summary=payload.reason,
        created_by_admin_membership_id=principal.membership_id,
        state="proposed",
        description=definition.get("description") or None,
        annotations=definition.get("annotations"),
        definition_digest=proposal.definition_digest,
        proposal_id=proposal.id,
        state_changed_at=now,
        state_reason="PROPOSED",
    )
    session.add(version)
    if proposal.status == "pending":
        proposal.status = "accepted"
        proposal.decided_by_admin_membership_id = principal.membership_id
        proposal.decided_at = now
        proposal.decision_reason = payload.reason
    await session.flush()
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="tool.version.proposed",
        reason=payload.reason,
        resource_kind="tool_version",
        resource_id=version.id,
        tool_id=tool.id,
        tool_version_id=version.id,
        extra={
            "version_number": next_number,
            "definition_digest": proposal.definition_digest,
            "proposal_id": str(proposal.id),
            "operation": mapping.operation,
            "permission_code": mapping.permission_code,
            "resource_type": mapping.resource_type,
        },
    )
    return version


def separation_required(settings: Settings, tool: Tool) -> bool:
    policy = settings.governance_separate_approver
    return policy == "always" or (policy == "high_risk" and tool.risk_class in HIGH_RISK)


async def approve_version(
    session: AsyncSession,
    *,
    request: Request,
    principal: AdminPrincipal,
    settings: Settings,
    tool_id: uuid.UUID,
    version_id: uuid.UUID,
    definition_digest: str,
    reason: str,
) -> ToolVersion:
    tool = await load_tool(session, principal, tool_id)
    version = await load_version(session, principal, tool, version_id)
    if version.state != "proposed":
        raise GovernanceError(409, "INVALID_VERSION_STATE", state=version.state)
    if version.definition_digest is None or definition_digest != version.definition_digest:
        raise GovernanceError(409, "DIGEST_MISMATCH")
    if (
        separation_required(settings, tool)
        and version.created_by_admin_membership_id == principal.membership_id
    ):
        raise GovernanceError(403, "SEPARATION_OF_DUTIES_REQUIRED")
    now = datetime.now(UTC)
    won = await session.scalar(
        update(ToolVersion)
        .where(ToolVersion.id == version.id, ToolVersion.state == "proposed")
        .values(
            state="approved",
            approved_by_admin_membership_id=principal.membership_id,
            approved_at=now,
            state_changed_at=now,
            state_reason="APPROVED",
        )
        .returning(ToolVersion.id)
    )
    if won is None:
        raise GovernanceError(409, "CONCURRENT_DECISION")
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="tool.version.approved",
        reason=reason,
        resource_kind="tool_version",
        resource_id=version.id,
        tool_id=tool.id,
        tool_version_id=version.id,
        extra={
            "definition_digest": version.definition_digest,
            "proposed_by": str(version.created_by_admin_membership_id),
            "separation_enforced": separation_required(settings, tool),
        },
    )
    await session.refresh(version)
    return version


async def activate_version(
    session: AsyncSession,
    *,
    request: Request | None,
    principal: AdminPrincipal,
    tool_id: uuid.UUID,
    version_id: uuid.UUID,
    reason: str,
) -> Tool:
    tool = await load_tool(session, principal, tool_id, for_update=True)
    version = await load_version(session, principal, tool, version_id)
    if version.state not in {"approved", "deprecated"}:
        raise GovernanceError(409, "INVALID_VERSION_STATE", state=version.state)
    observed = await latest_observed_digest(session, tool)
    if observed is not None:
        if version.definition_digest is None:
            raise GovernanceError(409, "DEFINITION_UNPINNED")
        if version.definition_digest != observed:
            raise GovernanceError(409, "DEFINITION_DRIFTED")

    before = tool_snapshot(tool)
    previous_number: int | None = None
    now = datetime.now(UTC)
    previous = await session.scalar(
        select(ToolVersion).where(
            ToolVersion.organization_id == principal.organization_id,
            ToolVersion.tool_id == tool.id,
            ToolVersion.state == "active",
        )
    )
    if previous is not None and previous.id != version.id:
        previous_number = previous.version_number
        await session.execute(
            update(ToolVersion)
            .where(ToolVersion.id == previous.id, ToolVersion.state == "active")
            .values(state="deprecated", state_changed_at=now, state_reason="SUPERSEDED")
        )
    elif tool.active_version_id is not None and tool.active_version_id != version.id:
        previous_number = await session.scalar(
            select(ToolVersion.version_number).where(ToolVersion.id == tool.active_version_id)
        )
    won = await session.scalar(
        update(ToolVersion)
        .where(ToolVersion.id == version.id, ToolVersion.state.in_(("approved", "deprecated")))
        .values(state="active", state_changed_at=now, state_reason="ACTIVATED")
        .returning(ToolVersion.id)
    )
    if won is None:
        raise GovernanceError(409, "CONCURRENT_DECISION")
    tool.active_version_id = version.id
    tool.status = "active"
    tool.revision += 1
    is_rollback = previous_number is not None and version.version_number < previous_number
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="tool.version.activated",
        reason=reason,
        resource_kind="tool",
        resource_id=tool.id,
        before=before,
        after=tool_snapshot(tool),
        reason_code="TOOL_VERSION_ROLLBACK" if is_rollback else "TOOL_VERSION_ACTIVATED",
        tool_id=tool.id,
        tool_version_id=version.id,
        extra={
            "previous_version_number": previous_number,
            "version_number": version.version_number,
            "definition_digest": version.definition_digest,
        },
    )
    return tool


async def revoke_version(
    session: AsyncSession,
    *,
    request: Request,
    principal: AdminPrincipal,
    tool_id: uuid.UUID,
    version_id: uuid.UUID,
    reason: str,
) -> ToolVersion:
    tool = await load_tool(session, principal, tool_id, for_update=True)
    version = await load_version(session, principal, tool, version_id)
    if version.state == "revoked":
        raise GovernanceError(409, "INVALID_VERSION_STATE", state=version.state)
    before = tool_snapshot(tool)
    await session.execute(
        update(ToolVersion)
        .where(ToolVersion.id == version.id, ToolVersion.state == version.state)
        .values(state="revoked", state_changed_at=datetime.now(UTC), state_reason="REVOKED")
    )
    if tool.active_version_id == version.id:
        tool.active_version_id = None
        tool.status = "disabled"
        tool.revision += 1
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="tool.version.revoked",
        reason=reason,
        resource_kind="tool_version",
        resource_id=version.id,
        before=before,
        after=tool_snapshot(tool),
        tool_id=tool.id,
        tool_version_id=version.id,
    )
    await session.flush()
    await session.refresh(version)
    return version


async def reject_proposal(
    session: AsyncSession,
    *,
    request: Request,
    principal: AdminPrincipal,
    proposal_id: uuid.UUID,
    reason: str,
) -> ToolProposal:
    proposal = await session.scalar(
        select(ToolProposal)
        .where(
            ToolProposal.id == proposal_id,
            ToolProposal.organization_id == principal.organization_id,
        )
        .with_for_update()
    )
    if proposal is None:
        raise not_found("TOOL_PROPOSAL_NOT_FOUND")
    if proposal.status != "pending":
        raise GovernanceError(409, "PROPOSAL_ALREADY_DECIDED", status=proposal.status)
    proposal.status = "rejected"
    proposal.decided_by_admin_membership_id = principal.membership_id
    proposal.decided_at = datetime.now(UTC)
    proposal.decision_reason = reason
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="tool.proposal.rejected",
        reason=reason,
        resource_kind="tool_proposal",
        resource_id=proposal.id,
        extra={"definition_digest": proposal.definition_digest},
    )
    return proposal
