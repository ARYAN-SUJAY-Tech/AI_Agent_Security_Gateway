from __future__ import annotations

from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principals import AgentPrincipal, TenantContext
from app.database.session import get_db_session
from app.services.credentials import authenticate_agent_token


async def get_agent_principal(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> AgentPrincipal:
    """Authenticate an agent and attach its server-derived tenant context.

    This is a database-backed FastAPI dependency rather than global ASGI
    middleware: only explicitly protected data-plane routes invoke it, and
    it participates in FastAPI's request-scoped database dependency lifecycle.
    """
    authorization = request.headers.get("Authorization", "")
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token or token.strip() != token:
        raise HTTPException(
            status_code=401,
            detail={"code": "AUTHENTICATION_REQUIRED"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    principal = await authenticate_agent_token(session, token)
    request.state.agent_principal = principal
    request.state.tenant_context = TenantContext(
        organization_id=principal.organization_id,
        principal_type="agent",
        principal_id=principal.agent_id,
    )
    return principal


CurrentAgent = Annotated[AgentPrincipal, Depends(get_agent_principal)]
