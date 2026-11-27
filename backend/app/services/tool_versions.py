"""Explicit active tool versions: activation and rollback (WP6.5, ADR 0009).

Published versions are immutable (``trg_tool_versions_immutable``). Changing
what executes means re-pointing ``tools.active_version_id``; the database
guarantees the target belongs to the same tool and tenant. Every change is
audited in the same transaction with the previous and new versions and the
administrator's reason. The control-plane API arrives in Milestone 7.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principals import AdminPrincipal
from app.database.models import AuditEvent, Tool, ToolVersion


class ToolVersionNotFoundError(LookupError):
    """The tool or version does not exist in the administrator's tenant."""


async def activate_tool_version(
    session: AsyncSession,
    *,
    principal: AdminPrincipal,
    tool_id: uuid.UUID,
    version_id: uuid.UUID,
    reason: str,
) -> Tool:
    reason = reason.strip()
    if not reason or len(reason) > 500:
        raise ValueError("An activation reason of 1-500 characters is required")
    tool = await session.scalar(
        select(Tool)
        .where(Tool.id == tool_id, Tool.organization_id == principal.organization_id)
        .with_for_update()
    )
    version = await session.scalar(
        select(ToolVersion).where(
            ToolVersion.id == version_id,
            ToolVersion.tool_id == tool_id,
            ToolVersion.organization_id == principal.organization_id,
        )
    )
    if tool is None or version is None:
        raise ToolVersionNotFoundError("Tool version not found")

    previous_id = tool.active_version_id
    previous_number: int | None = None
    if previous_id is not None:
        previous_number = await session.scalar(
            select(ToolVersion.version_number).where(
                ToolVersion.id == previous_id,
                ToolVersion.organization_id == principal.organization_id,
            )
        )
    is_rollback = previous_number is not None and version.version_number < previous_number

    tool.active_version_id = version.id
    session.add(
        AuditEvent(
            organization_id=principal.organization_id,
            actor_type="admin",
            actor_id=principal.admin_user_id,
            event_type="tool.version.activated",
            outcome="success",
            reason_code="TOOL_VERSION_ROLLBACK" if is_rollback else "TOOL_VERSION_ACTIVATED",
            tool_id=tool.id,
            tool_version_id=version.id,
            correlation_id=uuid.uuid4(),
            metadata_json={
                "previous_version_id": str(previous_id) if previous_id else None,
                "previous_version_number": previous_number,
                "version_number": version.version_number,
                "reason": reason,
                "admin_membership_id": str(principal.membership_id),
            },
        )
    )
    await session.commit()
    return tool
