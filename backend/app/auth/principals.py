from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal


@dataclass(frozen=True, slots=True)
class AdminIdentity:
    admin_user_id: uuid.UUID
    issuer: str
    subject: str


@dataclass(frozen=True, slots=True)
class AdminPrincipal:
    admin_user_id: uuid.UUID
    membership_id: uuid.UUID
    organization_id: uuid.UUID
    role: str
    issuer: str
    subject: str


@dataclass(frozen=True, slots=True)
class AgentPrincipal:
    organization_id: uuid.UUID
    agent_id: uuid.UUID
    credential_id: uuid.UUID
    principal_type: str = "agent"
    authenticated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Tenant identity derived from a verified gateway principal."""

    organization_id: uuid.UUID
    principal_type: Literal["agent", "admin"]
    principal_id: uuid.UUID
