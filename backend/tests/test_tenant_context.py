from __future__ import annotations

import uuid

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app.auth.agent import get_agent_principal
from app.auth.principals import AdminPrincipal, AgentPrincipal, TenantContext
from app.database.models import Organization
from app.repositories.tenant import TenantScopedRepository


def _request(headers: list[tuple[bytes, bytes]]) -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/mcp",
        "headers": headers,
        "query_string": b"",
        "server": ("test", 80),
        "scheme": "http",
        "client": ("127.0.0.1", 12345),
        "root_path": "",
    }
    return Request(scope)


@pytest.mark.asyncio
async def test_agent_auth_rejects_missing_bearer_without_database_access() -> None:
    request = _request([])
    with pytest.raises(HTTPException) as exc:
        await get_agent_principal(request, session=None)  # type: ignore[arg-type]
    assert exc.value.status_code == 401
    assert exc.value.detail == {"code": "AUTHENTICATION_REQUIRED"}


@pytest.mark.asyncio
async def test_agent_auth_rejects_non_bearer_scheme_without_database_access() -> None:
    request = _request([(b"authorization", b"Basic dXNlcjpwYXNz")])
    with pytest.raises(HTTPException) as exc:
        await get_agent_principal(request, session=None)  # type: ignore[arg-type]
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_agent_auth_derives_tenant_from_authenticated_principal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.auth.agent as agent_auth

    organization_id = uuid.uuid4()
    agent_id = uuid.uuid4()
    credential_id = uuid.uuid4()
    principal = AgentPrincipal(organization_id, agent_id, credential_id)
    observed: dict[str, str] = {}

    async def fake_authenticate_agent_token(session: object, token: str) -> AgentPrincipal:
        observed["token"] = token
        return principal

    monkeypatch.setattr(agent_auth, "authenticate_agent_token", fake_authenticate_agent_token)
    request = _request(
        [
            (b"authorization", b"Bearer asg_live_valid-token"),
            (b"x-organization-id", str(uuid.uuid4()).encode("ascii")),
            (b"x-agent-id", str(uuid.uuid4()).encode("ascii")),
        ]
    )

    actual = await get_agent_principal(request, session=object())  # type: ignore[arg-type]

    assert actual == principal
    assert observed["token"] == "asg_live_valid-token"
    assert request.state.agent_principal == principal
    assert request.state.tenant_context == TenantContext(
        organization_id=organization_id,
        principal_type="agent",
        principal_id=agent_id,
    )


def test_tenant_repository_rejects_non_tenant_owned_models() -> None:
    principal = AdminPrincipal(
        admin_user_id=uuid.uuid4(),
        membership_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        role="admin",
        issuer="https://issuer.example",
        subject="admin-subject",
    )
    with pytest.raises(TypeError, match="tenant-owned model"):
        TenantScopedRepository(session=None, principal=principal, model=Organization)  # type: ignore[arg-type]
