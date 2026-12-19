from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Callable
from typing import Any

import httpx
import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import local
from app.auth.principals import AdminIdentity, AdminPrincipal, TenantContext
from app.core.config import Settings, get_settings
from app.database.models import AdminMembership, AdminUser, Organization
from app.database.session import get_db_session

logger = logging.getLogger(__name__)
_JWKS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_JWKS_LOCK = asyncio.Lock()
_JWKS_TTL_SECONDS = 300


async def _load_jwks(url: str, timeout_seconds: int) -> dict[str, Any]:
    now = time.monotonic()
    cached = _JWKS_CACHE.get(url)
    if cached is not None and cached[0] > now:
        return cached[1]
    async with _JWKS_LOCK:
        cached = _JWKS_CACHE.get(url)
        if cached is not None and cached[0] > time.monotonic():
            return cached[1]
        async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
            response = await client.get(url, headers={"Accept": "application/json"})
            response.raise_for_status()
            document = response.json()
        if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
            raise ValueError("Invalid JWKS document")
        keys = [item for item in document["keys"] if isinstance(item, dict)]
        if not keys:
            raise ValueError("JWKS contains no usable keys")
        normalized = {"keys": keys}
        _JWKS_CACHE[url] = (time.monotonic() + _JWKS_TTL_SECONDS, normalized)
        return normalized


async def _decode_admin_token(token: str, settings: Settings) -> dict[str, Any]:
    issuer = settings.admin_oidc_issuer
    audience = settings.admin_oidc_audience
    jwks_url = settings.admin_oidc_jwks_url
    if not issuer or not audience or not jwks_url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "ADMIN_IDENTITY_PROVIDER_NOT_CONFIGURED"},
        )
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != settings.admin_oidc_allowed_algorithm:
            raise ValueError("Unexpected signing algorithm")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise ValueError("Missing key identifier")
        jwks = await _load_jwks(jwks_url, settings.admin_oidc_jwks_timeout_seconds)
        matching = [
            key for key in jwks["keys"] if key.get("kid") == kid and key.get("use", "sig") == "sig"
        ]
        if len(matching) != 1:
            _JWKS_CACHE.pop(jwks_url, None)
            jwks = await _load_jwks(jwks_url, settings.admin_oidc_jwks_timeout_seconds)
            matching = [
                key
                for key in jwks["keys"]
                if key.get("kid") == kid and key.get("use", "sig") == "sig"
            ]
        if len(matching) != 1:
            raise ValueError("Signing key not found")
        signing_key = jwt.PyJWK.from_dict(
            matching[0], algorithm=settings.admin_oidc_allowed_algorithm
        ).key
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=[settings.admin_oidc_allowed_algorithm],
            audience=audience,
            issuer=issuer,
            options={"require": ["exp", "iat", "sub", "iss", "aud"]},
            leeway=30,
        )
        if not isinstance(claims, dict):
            raise ValueError("Invalid token claims")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise ValueError("Invalid subject")
        return claims
    except HTTPException:
        raise
    except (httpx.HTTPError, jwt.PyJWTError, ValueError, TypeError, KeyError):
        logger.warning("Administrator token validation failed")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_AUTHENTICATION"},
            headers={"WWW-Authenticate": "Bearer"},
        ) from None


async def get_admin_identity(
    request: Request,
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> AdminIdentity:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail={"code": "AUTHENTICATION_REQUIRED"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization[7:].strip()
    if not token or len(token) > 16384:
        raise HTTPException(
            status_code=401,
            detail={"code": "INVALID_AUTHENTICATION"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    if settings.admin_login == "local":
        local_identity = (
            await local.authenticate_session(session, token)
            if token.startswith(local.SESSION_PREFIX)
            else None
        )
        if local_identity is None:
            raise HTTPException(
                status_code=401,
                detail={"code": "INVALID_AUTHENTICATION"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        request.state.admin_identity = local_identity
        return local_identity
    claims = await _decode_admin_token(token, settings)
    issuer = str(claims["iss"])
    subject = str(claims["sub"])
    external_subject = f"{issuer}|{subject}"
    if len(external_subject) > 255:
        raise HTTPException(status_code=401, detail={"code": "INVALID_AUTHENTICATION"})
    user = await session.scalar(
        select(AdminUser).where(
            AdminUser.external_subject == external_subject, AdminUser.status == "active"
        )
    )
    if user is None:
        raise HTTPException(status_code=403, detail={"code": "ADMIN_IDENTITY_NOT_PROVISIONED"})
    identity = AdminIdentity(user.id, issuer, subject)
    request.state.admin_identity = identity
    return identity


async def get_admin_principal(
    request: Request,
    organization_context: str | None = Header(default=None, alias="X-Organization-ID"),
    identity: AdminIdentity = Depends(get_admin_identity),
    session: AsyncSession = Depends(get_db_session),
) -> AdminPrincipal:
    if not organization_context:
        raise HTTPException(status_code=400, detail={"code": "ORGANIZATION_CONTEXT_REQUIRED"})
    try:
        organization_id = uuid.UUID(organization_context)
    except ValueError:
        raise HTTPException(
            status_code=400, detail={"code": "INVALID_ORGANIZATION_CONTEXT"}
        ) from None
    result = await session.execute(
        select(AdminMembership, Organization)
        .join(Organization, Organization.id == AdminMembership.organization_id)
        .where(
            AdminMembership.admin_user_id == identity.admin_user_id,
            AdminMembership.organization_id == organization_id,
            AdminMembership.status == "active",
            Organization.status == "active",
        )
    )
    row = result.one_or_none()
    if row is None:
        raise HTTPException(status_code=403, detail={"code": "ORGANIZATION_ACCESS_DENIED"})
    membership, _organization = row
    principal = AdminPrincipal(
        identity.admin_user_id,
        membership.id,
        organization_id,
        membership.role,
        identity.issuer,
        identity.subject,
    )
    request.state.admin_principal = principal
    request.state.tenant_context = TenantContext(
        organization_id=principal.organization_id,
        principal_type="admin",
        principal_id=principal.admin_user_id,
    )
    return principal


def require_admin_roles(*roles: str) -> Callable[..., Any]:
    async def dependency(
        principal: AdminPrincipal = Depends(get_admin_principal),
    ) -> AdminPrincipal:
        if principal.role not in roles:
            raise HTTPException(status_code=403, detail={"code": "INSUFFICIENT_ADMIN_ROLE"})
        return principal

    return dependency
