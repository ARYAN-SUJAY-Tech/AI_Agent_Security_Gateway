from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import AuditEvent

_ALLOWED_METADATA_KEYS = frozenset(
    {
        "agent_name",
        "credential_id",
        "credential_type",
        "previous_status",
        "new_status",
        "overlap_seconds",
        "membership_role",
    }
)


def add_audit_event(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    actor_id: uuid.UUID,
    event_type: str,
    correlation_id: uuid.UUID,
    request_id: str | None,
    metadata: dict[str, Any] | None = None,
    agent_id: uuid.UUID | None = None,
    credential_id: uuid.UUID | None = None,
    outcome: str = "success",
) -> None:
    safe_metadata = {
        key: value for key, value in (metadata or {}).items() if key in _ALLOWED_METADATA_KEYS
    }
    session.add(
        AuditEvent(
            organization_id=organization_id,
            actor_type="admin",
            actor_id=actor_id,
            agent_id=agent_id,
            credential_id=credential_id,
            event_type=event_type,
            outcome=outcome,
            correlation_id=correlation_id,
            request_id=request_id,
            metadata_json=safe_metadata,
        )
    )
