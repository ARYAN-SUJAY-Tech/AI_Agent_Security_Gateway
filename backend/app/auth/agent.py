from __future__ import annotations

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principals import AgentPrincipal
from app.database.session import get_db_session
from app.services.credentials import authenticate_agent_token


async def get_agent_principal(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> AgentPrincipal:
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail={"code": "AUTHENTICATION_REQUIRED"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    principal = await authenticate_agent_token(session, authorization[7:].strip())
    request.state.agent_principal = principal
    return principal
