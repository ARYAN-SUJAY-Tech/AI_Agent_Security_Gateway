"""Compatibility wrapper: version activation now lives in the governance lifecycle.

``activate_tool_version`` keeps the Milestone 6 service signature and
delegates to :func:`app.governance.lifecycle.activate_version`, which enforces
the version state machine, definition pinning and audit (ADR 0009, ADR 0010).
"""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principals import AdminPrincipal
from app.database.models import Tool
from app.governance.common import GovernanceError
from app.governance.lifecycle import activate_version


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
    try:
        tool = await activate_version(
            session,
            request=None,
            principal=principal,
            tool_id=tool_id,
            version_id=version_id,
            reason=reason,
        )
    except GovernanceError as exc:
        if exc.status_code == 404:
            raise ToolVersionNotFoundError("Tool version not found") from exc
        raise
    await session.commit()
    return tool
