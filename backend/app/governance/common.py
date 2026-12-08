"""Shared control-plane governance primitives (WP7.1).

* Role sets. The existing membership roles map onto the specification's
  governance roles: ``owner`` (everything), ``admin`` (security admin:
  registry, discovery, proposals, grants, revocation), ``operator`` (tool
  approver: approve, activate, roll back) and ``auditor`` (read-only).
* Optimistic concurrency: mutable records expose ``revision`` as a strong
  ETag; updates must send ``If-Match`` (428 if missing, 412 if stale).
* Governance audit: every change is appended with the actor, the record's
  before/after digest, the changed fields and the administrator's reason.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principals import AdminPrincipal
from app.database.models import AuditEvent
from app.governance.definitions import digest_of

READ_ROLES = ("owner", "admin", "operator", "auditor")
MANAGE_ROLES = ("owner", "admin")
APPROVE_ROLES = ("owner", "admin", "operator")


class GovernanceError(HTTPException):
    def __init__(self, status_code: int, code: str, **details: Any) -> None:
        super().__init__(status_code=status_code, detail={"code": code, **details})


def not_found(code: str) -> GovernanceError:
    # Used for both "missing" and "other tenant": existence is never revealed.
    return GovernanceError(404, code)


def etag(revision: int) -> str:
    return f'"{revision}"'


def require_revision(if_match: str | None, current: int) -> None:
    if if_match is None:
        raise GovernanceError(428, "PRECONDITION_REQUIRED", hint="Send If-Match with the ETag")
    candidate = if_match.strip()
    if candidate.startswith("W/"):
        raise GovernanceError(412, "PRECONDITION_FAILED", current_etag=etag(current))
    if candidate != etag(current):
        raise GovernanceError(412, "PRECONDITION_FAILED", current_etag=etag(current))


def correlation_id(request: Request) -> uuid.UUID:
    value = getattr(request.state, "correlation_id", None)
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        return uuid.uuid4()


def record_digest(state: dict[str, Any] | None) -> str | None:
    return digest_of(state) if state is not None else None


def add_governance_event(
    session: AsyncSession,
    *,
    request: Request | None,
    principal: AdminPrincipal | None,
    organization_id: uuid.UUID,
    event_type: str,
    reason: str | None,
    resource_kind: str,
    resource_id: uuid.UUID,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    reason_code: str | None = None,
    outcome: str = "success",
    tool_id: uuid.UUID | None = None,
    tool_version_id: uuid.UUID | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    """Append a governance audit event (system actor when ``principal`` is None)."""
    changed = (
        sorted(
            key
            for key in set(before or {}) | set(after or {})
            if (before or {}).get(key) != (after or {}).get(key)
        )
        if before is not None and after is not None
        else None
    )
    metadata: dict[str, Any] = {
        "resource_kind": resource_kind,
        "resource_id": str(resource_id),
        "reason": reason,
        "before_digest": record_digest(before),
        "after_digest": record_digest(after),
        "changed_fields": changed,
    }
    if principal is not None:
        metadata["admin_membership_id"] = str(principal.membership_id)
        metadata["admin_role"] = principal.role
    metadata.update(extra or {})
    session.add(
        AuditEvent(
            organization_id=organization_id,
            actor_type="admin" if principal is not None else "system",
            actor_id=principal.admin_user_id if principal is not None else None,
            event_type=event_type,
            outcome=outcome,
            reason_code=reason_code,
            tool_id=tool_id,
            tool_version_id=tool_version_id,
            correlation_id=correlation_id(request) if request is not None else uuid.uuid4(),
            request_id=getattr(request.state, "request_id", None) if request is not None else None,
            metadata_json=metadata,
        )
    )
