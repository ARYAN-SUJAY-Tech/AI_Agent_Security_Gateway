"""Control-plane request/response models (Milestone 7).

Every mutating request carries a ``reason`` that is written to the audit
trail. Unknown fields are rejected (``extra="forbid"``) so a client cannot
smuggle tenant IDs, states or digests the server did not ask for.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_PUBLIC_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Reason(_Strict):
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("reason")
    @classmethod
    def _strip(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("reason must not be blank")
        return value


# --- Upstreams (WP7.1) ------------------------------------------------------


class UpstreamCreate(Reason):
    name: str = Field(min_length=1, max_length=200)
    endpoint_url: str = Field(min_length=8, max_length=1000)
    transport: Literal["streamable_http"] = "streamable_http"


class UpstreamUpdate(Reason):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    endpoint_url: str | None = Field(default=None, min_length=8, max_length=1000)


class UpstreamRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    transport: str
    endpoint_url: str | None
    status: str
    revision: int
    credential_configured: bool = False
    created_at: datetime
    updated_at: datetime
    revoked_at: datetime | None


# --- Proposals and tools (WP7.2 / WP7.3) -------------------------------------


class ProposalRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    upstream_server_id: uuid.UUID
    upstream_name: str
    definition_digest: str
    status: str
    flags: list[Any]
    previous_proposal_id: uuid.UUID | None
    first_seen_at: datetime
    last_seen_at: datetime
    decided_at: datetime | None
    decision_reason: str | None


class ToolCreate(Reason):
    upstream_server_id: uuid.UUID
    upstream_name: str = Field(min_length=1, max_length=200)
    public_name: str = Field(min_length=1, max_length=128)
    risk_class: Literal["low", "standard", "high", "critical"] = "standard"
    timeout_ms: int = Field(default=15_000, ge=100, le=120_000)

    @field_validator("public_name")
    @classmethod
    def _public_name(cls, value: str) -> str:
        if not _PUBLIC_NAME.fullmatch(value):
            raise ValueError("public_name must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
        return value


class ToolUpdate(Reason):
    risk_class: Literal["low", "standard", "high", "critical"] | None = None
    timeout_ms: int | None = Field(default=None, ge=100, le=120_000)


class ToolRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    upstream_server_id: uuid.UUID
    public_name: str
    upstream_name: str
    status: str
    risk_class: str
    timeout_ms: int
    active_version_id: uuid.UUID | None
    revision: int
    created_at: datetime
    updated_at: datetime


class AuthorizationMapping(_Strict):
    operation: str = Field(min_length=1, max_length=100)
    permission_code: str = Field(min_length=1, max_length=160)
    resource_type: str = Field(min_length=1, max_length=100)
    resource_id_pointer: str | None = Field(default=None, max_length=256)
    resource_id_argument: str | None = Field(default=None, max_length=200)


class VersionPropose(Reason):
    proposal_id: uuid.UUID
    definition_digest: str
    authorization: AuthorizationMapping

    @field_validator("definition_digest")
    @classmethod
    def _digest(cls, value: str) -> str:
        if not _DIGEST.fullmatch(value):
            raise ValueError("definition_digest must be a lowercase SHA-256 hex digest")
        return value


class VersionApprove(Reason):
    definition_digest: str

    @field_validator("definition_digest")
    @classmethod
    def _digest(cls, value: str) -> str:
        if not _DIGEST.fullmatch(value):
            raise ValueError("definition_digest must be a lowercase SHA-256 hex digest")
        return value


class VersionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    tool_id: uuid.UUID
    version_number: int
    state: str
    state_reason: str | None
    state_changed_at: datetime | None
    definition_digest: str | None
    proposal_id: uuid.UUID | None
    description: str | None
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None
    annotations: dict[str, Any] | None
    configuration: dict[str, Any]
    created_by_admin_membership_id: uuid.UUID | None
    approved_by_admin_membership_id: uuid.UUID | None
    approved_at: datetime | None
    created_at: datetime


class DryRunRequest(_Strict):
    agent_id: uuid.UUID
    arguments: dict[str, Any] = Field(default_factory=dict)
    version_id: uuid.UUID | None = None


# --- Grants ------------------------------------------------------------------


class GrantCreate(Reason):
    permission_code: str = Field(min_length=1, max_length=160)
    resource_type: str = Field(min_length=1, max_length=100)
    effect: Literal["allow", "deny"]
    resource_ids: list[str] | None = Field(default=None, max_length=1_000)
    namespace: str | None = Field(default=None, max_length=500)
    expires_at: datetime | None = None

    @field_validator("resource_ids")
    @classmethod
    def _ids(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        cleaned = [item.strip() for item in value]
        if not cleaned or any(not item or len(item) > 512 for item in cleaned):
            raise ValueError("resource_ids must be non-empty strings of at most 512 characters")
        return list(dict.fromkeys(cleaned))

    @field_validator("expires_at")
    @classmethod
    def _expiry(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value <= datetime.now(UTC)):
            raise ValueError("expires_at must be a future timezone-aware timestamp")
        return value


class GrantRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    agent_id: uuid.UUID
    permission_id: uuid.UUID
    effect: str
    resource_type: str
    resource_scope: dict[str, Any]
    created_at: datetime
    expires_at: datetime | None


# --- Upstream credentials (Milestone 8) ---------------------------------------


class OAuthClientCredentials(_Strict):
    token_url: str = Field(min_length=8, max_length=1000)
    client_id: str = Field(min_length=1, max_length=255)
    scope: str | None = Field(default=None, max_length=1000)
    resource: str | None = Field(default=None, max_length=1000)
    client_auth: Literal["client_secret_basic", "client_secret_post"] = "client_secret_basic"


class CredentialBind(Reason):
    """Bind a secret *reference* (never a secret value) to an upstream."""

    kind: Literal["bearer", "header", "oauth2_client_credentials"]
    secret_ref: str = Field(min_length=3, max_length=700)
    header_name: str | None = Field(default=None, max_length=100)
    oauth: OAuthClientCredentials | None = None


class CredentialRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    upstream_server_id: uuid.UUID
    kind: str
    secret_ref: str
    header_name: str | None
    oauth_token_url: str | None
    oauth_client_id: str | None
    oauth_scope: str | None
    oauth_resource: str | None
    oauth_client_auth: str | None
    destination: str
    status: str
    rotated_from_id: uuid.UUID | None
    created_at: datetime
    revoked_at: datetime | None
    revoked_reason: str | None
