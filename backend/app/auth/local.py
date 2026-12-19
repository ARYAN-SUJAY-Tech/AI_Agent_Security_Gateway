"""Built-in administrator sign-in: passwords and sessions (ADR 0013).

For teams without an identity provider (``ADMIN_LOGIN=local``). It only
*authenticates*: roles and tenancy still come from memberships, checked on
every request, exactly as with OIDC.

* Passwords are hashed with scrypt and a random salt.
* Sessions are opaque random tokens sent as a bearer header (no cookies, so no
  CSRF). Only their SHA-256 digest is stored, and they can be revoked.
* Repeated failures lock the account for a growing, bounded time. Unknown
  accounts, wrong passwords and locked accounts are indistinguishable.
* Hashing is memory-hard, so concurrent attempts are capped *before* a
  database connection is taken: a login flood cannot starve the gateway.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import re
import secrets
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.principals import AdminIdentity
from app.database.models import (
    AdminLocalCredential,
    AdminMembership,
    AdminSession,
    AdminUser,
    AuditEvent,
)

LOCAL_ISSUER = "local"
SESSION_PREFIX = "asg_admin_"
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
TEMPORARY_PASSWORD_LIFETIME = timedelta(days=7)
LOCKOUT_THRESHOLD = 5
MAX_LOCKOUT = timedelta(minutes=15)

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_EMAIL = re.compile(r"^[^\s@|]+@[^\s@|]+$")
_MAX_CONCURRENT_HASHES = 4
_MAX_PENDING = 16


class _HashLimiter:
    """At most 4 hashes at once and 16 waiting; anything beyond gets a 429."""

    def __init__(self) -> None:
        self._semaphore = asyncio.Semaphore(_MAX_CONCURRENT_HASHES)
        self._pending = 0

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        if self._pending >= _MAX_PENDING:
            raise HTTPException(
                status_code=429, detail={"code": "LOGIN_BUSY"}, headers={"Retry-After": "5"}
            )
        self._pending += 1
        try:
            async with self._semaphore:
                yield
        finally:
            self._pending -= 1


limiter = _HashLimiter()


def normalize_email(value: str) -> str:
    email = value.strip().lower()
    if len(email) > 200 or not _EMAIL.fullmatch(email) or not email.isprintable():
        raise ValueError("a valid email address is required")
    return email


def external_subject(email: str) -> str:
    return f"{LOCAL_ISSUER}|{email}"


def validate_new_password(password: str, email: str) -> None:
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"the password must have {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters"
        )
    if password.lower() == email or len(set(password)) < 5:
        raise ValueError("the password is too easy to guess")


def generate_password() -> str:
    return secrets.token_urlsafe(18)


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=32,
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    encoded = (base64.b64encode(part).decode("ascii") for part in (salt, _scrypt(password, salt)))
    return "$".join(["scrypt", str(_SCRYPT_N), str(_SCRYPT_R), str(_SCRYPT_P), *encoded])


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, expected = stored.split("$")
        if (scheme, int(n), int(r), int(p)) != ("scrypt", _SCRYPT_N, _SCRYPT_R, _SCRYPT_P):
            return False
        return hmac.compare_digest(
            _scrypt(password, base64.b64decode(salt)), base64.b64decode(expected)
        )
    except (ValueError, TypeError):
        return False


# Verified when the account does not exist, so the response time is the same.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(32))


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def lockout_for(failed_attempts: int) -> timedelta | None:
    if failed_attempts < LOCKOUT_THRESHOLD:
        return None
    return min(MAX_LOCKOUT, timedelta(minutes=2 ** min(failed_attempts - LOCKOUT_THRESHOLD, 8)))


def invalid_login() -> HTTPException:
    return HTTPException(status_code=401, detail={"code": "INVALID_LOGIN"})


async def _audit(
    session: AsyncSession,
    user: AdminUser,
    event_type: str,
    *,
    outcome: str,
    correlation_id: uuid.UUID,
    reason_code: str | None = None,
) -> None:
    """Record the event in every organization the administrator belongs to."""
    organizations = await session.scalars(
        select(AdminMembership.organization_id).where(
            AdminMembership.admin_user_id == user.id, AdminMembership.status == "active"
        )
    )
    for organization_id in organizations.all():
        session.add(
            AuditEvent(
                organization_id=organization_id,
                actor_type="admin",
                actor_id=user.id,
                event_type=event_type,
                outcome=outcome,
                reason_code=reason_code,
                correlation_id=correlation_id,
                metadata_json={"method": "local"},
            )
        )


async def _verify(
    session: AsyncSession, email: str, password: str, correlation_id: uuid.UUID
) -> tuple[AdminUser, AdminLocalCredential]:
    """Check a password and update lockout state. Commits on failure."""
    row = (
        await session.execute(
            select(AdminUser, AdminLocalCredential)
            .join(AdminLocalCredential, AdminLocalCredential.admin_user_id == AdminUser.id)
            .where(AdminUser.external_subject == external_subject(email))
            # Serialize attempts on one account, so parallel guesses all count.
            .with_for_update(of=AdminLocalCredential)
        )
    ).one_or_none()
    now = datetime.now(UTC)
    stored = row[1].password_hash if row is not None else _DUMMY_HASH
    matches = await asyncio.to_thread(verify_password, password, stored)
    if row is None:
        raise invalid_login()
    user, credential = row
    if credential.locked_until is not None and credential.locked_until > now:
        raise invalid_login()
    expired = credential.temporary_until is not None and credential.temporary_until <= now
    if not matches or expired or user.status != "active":
        credential.failed_attempts += 1
        lockout = lockout_for(credential.failed_attempts)
        if lockout is not None:
            credential.locked_until = now + lockout
            await _audit(
                session,
                user,
                "admin.login_locked",
                outcome="denied",
                correlation_id=correlation_id,
                reason_code="TOO_MANY_FAILED_LOGINS",
            )
        await session.commit()
        raise invalid_login()
    credential.failed_attempts = 0
    credential.locked_until = None
    return user, credential


async def _open_session(
    session: AsyncSession, user: AdminUser, lifetime: timedelta
) -> tuple[str, datetime]:
    now = datetime.now(UTC)
    await session.execute(delete(AdminSession).where(AdminSession.expires_at <= now))
    token = SESSION_PREFIX + secrets.token_urlsafe(32)
    expires_at = now + lifetime
    session.add(
        AdminSession(
            id=uuid.uuid4(),
            admin_user_id=user.id,
            token_digest=_digest(token),
            expires_at=expires_at,
        )
    )
    return token, expires_at


async def login(
    session: AsyncSession,
    *,
    email: str,
    password: str,
    lifetime: timedelta,
    correlation_id: uuid.UUID,
) -> tuple[str, datetime]:
    async with limiter.slot():
        user, credential = await _verify(session, email, password, correlation_id)
        if credential.temporary_until is not None:
            await session.commit()
            raise HTTPException(status_code=403, detail={"code": "PASSWORD_CHANGE_REQUIRED"})
        opened = await _open_session(session, user, lifetime)
        await _audit(session, user, "admin.login", outcome="success", correlation_id=correlation_id)
        await session.commit()
        return opened


async def change_password(
    session: AsyncSession,
    *,
    email: str,
    current_password: str,
    new_password: str,
    lifetime: timedelta,
    correlation_id: uuid.UUID,
) -> tuple[str, datetime]:
    """Replace the password, end every other session and open a new one."""
    async with limiter.slot():
        user, credential = await _verify(session, email, current_password, correlation_id)
        credential.password_hash = await asyncio.to_thread(hash_password, new_password)
        credential.temporary_until = None
        await session.execute(delete(AdminSession).where(AdminSession.admin_user_id == user.id))
        opened = await _open_session(session, user, lifetime)
        await _audit(
            session,
            user,
            "admin.password_changed",
            outcome="success",
            correlation_id=correlation_id,
        )
        await session.commit()
        return opened


async def logout(session: AsyncSession, token: str) -> None:
    await session.execute(delete(AdminSession).where(AdminSession.token_digest == _digest(token)))
    await session.commit()


async def authenticate_session(session: AsyncSession, token: str) -> AdminIdentity | None:
    user = await session.scalar(
        select(AdminUser)
        .join(AdminSession, AdminSession.admin_user_id == AdminUser.id)
        .where(
            AdminSession.token_digest == _digest(token),
            AdminSession.expires_at > datetime.now(UTC),
            AdminUser.status == "active",
        )
    )
    if user is None or not user.external_subject.startswith(f"{LOCAL_ISSUER}|"):
        return None
    return AdminIdentity(user.id, LOCAL_ISSUER, user.external_subject.split("|", 1)[1])


async def set_temporary_password(session: AsyncSession, user_id: uuid.UUID) -> str:
    """Create or replace a password that must be changed at the next sign-in."""
    password = generate_password()
    password_hash = await asyncio.to_thread(hash_password, password)
    credential = await session.get(AdminLocalCredential, user_id, with_for_update=True)
    if credential is None:
        credential = AdminLocalCredential(admin_user_id=user_id, password_hash=password_hash)
        session.add(credential)
    credential.password_hash = password_hash
    credential.temporary_until = datetime.now(UTC) + TEMPORARY_PASSWORD_LIFETIME
    credential.failed_attempts = 0
    credential.locked_until = None
    await session.execute(delete(AdminSession).where(AdminSession.admin_user_id == user_id))
    await session.flush()
    return password
