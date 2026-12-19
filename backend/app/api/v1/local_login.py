"""Built-in administrator sign-in endpoints (``ADMIN_LOGIN=local``, ADR 0013)."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.requests import Request
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import local
from app.core.config import Settings, get_settings
from app.database.session import get_db_session
from app.governance.common import correlation_id


def _local_only(settings: Settings = Depends(get_settings)) -> Settings:
    if settings.admin_login != "local":
        raise HTTPException(status_code=404, detail={"code": "LOCAL_LOGIN_DISABLED"})
    return settings


class _NoEchoRoute(APIRoute):
    """FastAPI's 422 body echoes the input, which here could be a password."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def wrapped(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError:
                raise HTTPException(status_code=422, detail={"code": "INVALID_REQUEST"}) from None

        return wrapped


router = APIRouter(prefix="/api/v1/auth/local", tags=["sign-in"], route_class=_NoEchoRoute)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=200)
    password: SecretStr = Field(min_length=1, max_length=local.MAX_PASSWORD_LENGTH)


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=200)
    current_password: SecretStr = Field(min_length=1, max_length=local.MAX_PASSWORD_LENGTH)
    # Length is checked in the handler, for a helpful error.
    new_password: SecretStr


def _email(value: str) -> str:
    try:
        return local.normalize_email(value)
    except ValueError:
        raise local.invalid_login() from None


def _session(response: Response, opened: tuple[str, datetime]) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    token, expires_at = opened
    return {"data": {"token": token, "token_type": "Bearer", "expires_at": expires_at.isoformat()}}


@router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(_local_only),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    return _session(
        response,
        await local.login(
            session,
            email=_email(payload.email),
            password=payload.password.get_secret_value(),
            lifetime=timedelta(hours=settings.admin_session_hours),
            correlation_id=correlation_id(request),
        ),
    )


@router.post("/password")
async def change_password(
    payload: PasswordChange,
    request: Request,
    response: Response,
    settings: Settings = Depends(_local_only),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    email = _email(payload.email)
    current = payload.current_password.get_secret_value()
    new = payload.new_password.get_secret_value()
    try:
        local.validate_new_password(new, email)
        if new == current:
            raise ValueError("the new password must differ from the current one")
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail={"code": "WEAK_PASSWORD", "reason_code": str(exc)}
        ) from None
    return _session(
        response,
        await local.change_password(
            session,
            email=email,
            current_password=current,
            new_password=new,
            lifetime=timedelta(hours=settings.admin_session_hours),
            correlation_id=correlation_id(request),
        ),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    authorization: str | None = Header(default=None),
    _settings: Settings = Depends(_local_only),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    if authorization and authorization.startswith(f"Bearer {local.SESSION_PREFIX}"):
        await local.logout(session, authorization[7:].strip())
