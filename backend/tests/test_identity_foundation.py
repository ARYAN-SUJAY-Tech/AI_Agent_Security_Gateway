from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException

from app.auth.admin import _decode_admin_token
from app.core.config import Settings
from app.database.models import AgentCredential
from app.schemas.identity import CredentialIssue, CredentialRotate
from app.services.credentials import _digest, _new_secret


def test_opaque_secret_is_high_entropy_and_verifiable() -> None:
    secret = _new_secret()
    assert len(secret) >= 40
    assert secret != _new_secret()
    assert _digest(secret) == _digest(secret)
    assert _digest(secret) != _digest(secret + "x")


def test_credential_issue_rejects_naive_expiry() -> None:
    with pytest.raises(ValueError):
        CredentialIssue(expires_at=datetime.now() + timedelta(days=1))


def test_credential_rotation_rejects_overlap_outside_contract() -> None:
    with pytest.raises(ValueError):
        CredentialRotate(overlap_seconds=86401)


def test_agent_credential_model_contains_rotation_deadline() -> None:
    assert "revokes_at" in AgentCredential.__table__.columns


@pytest.mark.asyncio
async def test_admin_auth_fails_closed_when_oidc_is_not_configured() -> None:
    settings = Settings(
        app_env="test",
        database_url="postgresql+asyncpg://test:test@localhost/test",
        admin_oidc_issuer=None,
        admin_oidc_audience=None,
        admin_oidc_jwks_url=None,
    )
    with pytest.raises(HTTPException) as exc:
        await _decode_admin_token("not-a-token", settings)
    assert exc.value.status_code == 503
    assert exc.value.detail["code"] == "ADMIN_IDENTITY_PROVIDER_NOT_CONFIGURED"


def test_identity_routes_are_registered() -> None:
    from app.main import app

    # Public OpenAPI paths are stable across FastAPI router internals.
    paths = set(app.openapi()["paths"])
    assert "/api/v1/agents" in paths
    assert "/api/v1/agents/{agent_id}/credentials/{credential_id}/rotate" in paths
    assert "/api/v1/me" in paths


def test_oidc_urls_require_https_except_loopback() -> None:
    with pytest.raises(ValueError):
        Settings(admin_oidc_issuer="http://identity.example.com")
    settings = Settings(
        admin_oidc_issuer="http://localhost:8080/issuer",
        admin_oidc_audience="asg",
        admin_oidc_jwks_url="http://localhost:8080/jwks",
    )
    assert settings.admin_oidc_issuer == "http://localhost:8080/issuer"


def test_empty_optional_oidc_environment_values_are_treated_as_unconfigured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ADMIN_OIDC_ISSUER", "")
    monkeypatch.setenv("ADMIN_OIDC_AUDIENCE", "")
    monkeypatch.setenv("ADMIN_OIDC_JWKS_URL", "")
    settings = Settings(_env_file=None)
    assert settings.admin_oidc_issuer is None
    assert settings.admin_oidc_audience is None
    assert settings.admin_oidc_jwks_url is None
