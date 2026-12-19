"""Built-in sign-in: password, lockout and request handling (no database)."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.auth import local
from app.core.config import Settings
from app.main import create_app


def test_password_hashes_are_salted_and_verify() -> None:
    first, second = (
        local.hash_password("correct horse battery"),
        local.hash_password("correct horse battery"),
    )
    assert first != second and "correct" not in first
    assert local.verify_password("correct horse battery", first)
    assert not local.verify_password("correct horse batterx", first)


@pytest.mark.parametrize("stored", ["", "plain", "scrypt$2$8$1$AA==$AA==", "scrypt$x$8$1$a$b"])
def test_malformed_or_weaker_hashes_never_verify(stored: str) -> None:
    assert local.verify_password("", stored) is False


@pytest.mark.parametrize("password", ["short", "a" * 20, "x" * 129, "owner@acme.example"])
def test_weak_passwords_are_refused(password: str) -> None:
    with pytest.raises(ValueError):
        local.validate_new_password(password, "owner@acme.example")


def test_lockout_grows_and_is_bounded() -> None:
    assert local.lockout_for(4) is None
    assert local.lockout_for(5) == timedelta(minutes=1)
    assert local.lockout_for(7) == timedelta(minutes=4)
    assert local.lockout_for(10_000) == timedelta(minutes=15)


@pytest.mark.parametrize("value", ["nope", "a@b|c", "a b@c", "@x", "local|a@b.c"])
def test_invalid_emails(value: str) -> None:
    with pytest.raises(ValueError):
        local.normalize_email(value)
    assert local.normalize_email(" Owner@Acme.Example ") == "owner@acme.example"


async def test_login_flood_is_refused_before_any_database_work() -> None:
    limiter = local._HashLimiter()
    release = asyncio.Event()

    async def hold() -> None:
        async with limiter.slot():
            await release.wait()

    holders = [asyncio.create_task(hold()) for _ in range(16)]
    await asyncio.sleep(0)
    with pytest.raises(HTTPException) as refused:
        async with limiter.slot():
            pass
    assert refused.value.status_code == 429
    release.set()
    await asyncio.gather(*holders)
    async with limiter.slot():  # capacity is returned
        pass


@pytest.mark.parametrize(
    "body",
    [
        {"password": "canary-password"},
        {"email": "a@b.c", "password": "canary-password", "extra": 1},
        {"email": "a@b.c", "password": "canary-password" * 20},
        ["canary-password"],
    ],
)
def test_malformed_login_never_echoes_the_password(body: object) -> None:
    settings = Settings(
        _env_file=None,
        admin_login="local",
        invocation_reconcile_interval_seconds=0,
        tool_drift_check_interval_seconds=0,
    )
    with TestClient(create_app(settings)) as client:
        response = client.post("/api/v1/auth/local/login", json=body)
    assert response.status_code == 422
    assert "canary-password" not in response.text


@pytest.mark.parametrize("path", ["login", "password", "logout"])
def test_endpoints_do_not_exist_with_oidc(path: str) -> None:
    client = TestClient(
        create_app(Settings(_env_file=None, admin_login="oidc")), raise_server_exceptions=False
    )
    body = {"email": "a@b.c", "password": "x", "current_password": "x", "new_password": "y"}
    if path != "logout":
        body = {
            k: v
            for k, v in body.items()
            if (k == "email") or (k == "password") == (path == "login")
        }
    assert client.post(f"/api/v1/auth/local/{path}", json=body).status_code == 404
