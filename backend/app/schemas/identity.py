from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    framework: str | None = Field(default=None, max_length=100)
    runtime_metadata: dict[str, Any] = Field(default_factory=dict, max_length=100)


class AgentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    framework: str | None = Field(default=None, max_length=100)
    runtime_metadata: dict[str, Any] | None = Field(default=None, max_length=100)


class CredentialIssue(BaseModel):
    model_config = ConfigDict(extra="forbid")
    credential_type: Literal["opaque_secret"] = "opaque_secret"
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value: datetime | None) -> datetime | None:
        if value is not None:
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError("expires_at must include a timezone")
            if value <= datetime.now(UTC):
                raise ValueError("expires_at must be in the future")
        return value


class CredentialRotate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    overlap_seconds: int = Field(default=0, ge=0, le=86400)
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value: datetime | None) -> datetime | None:
        if value is not None and (
            value.tzinfo is None or value.utcoffset() is None or value <= datetime.now(UTC)
        ):
            raise ValueError("expires_at must be a future timezone-aware timestamp")
        return value


class OrganizationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    slug: str
    status: str
    created_at: datetime


class AgentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    description: str | None
    framework: str | None
    runtime_metadata: dict[str, Any]
    status: str
    created_at: datetime
    activated_at: datetime | None
    disabled_at: datetime | None
    revoked_at: datetime | None


class CredentialRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    credential_type: str
    status: str
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    revokes_at: datetime | None
    last_used_at: datetime | None


class CredentialIssued(BaseModel):
    credential_id: uuid.UUID
    credential_type: str
    client_id: str
    client_secret: str
    expires_at: datetime | None
    warning: str = "This secret is displayed once. Store it securely; it cannot be retrieved again."
