"""Secret references and providers (WP8.1, ADR 0011).

A secret reference names a value in a provider; the gateway database never
stores the value. Format::

    <provider>:<path>#<key>       e.g. vault:asg/<organization_id>/billing#token

The path must sit under ``<SECRET_PATH_PREFIX>/<organization_id>/`` so one
tenant can never reference another tenant's secrets. Providers:

* ``vault``: HashiCorp Vault KV v2 over HTTPS (token from a file in
  production), optional namespace and private CA;
* ``development``: a local JSON file ``{"<path>#<key>": "value"}``, refused
  outside local/test;
* ``none``: every lookup fails closed.

Secret values are returned as ``SecretStr`` and never appear in exceptions,
logs or reprs.
"""

from __future__ import annotations

import json
import re
import ssl
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import httpx
from pydantic import SecretStr

from app.core.config import Settings

_PATH = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_./-]{0,511}$")
_KEY = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
MAX_SECRET_BYTES = 16_384
MAX_VAULT_RESPONSE_BYTES = 65_536


class SecretError(Exception):
    """A secret could not be obtained. ``reason_code`` is safe to log and audit."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class SecretRef:
    provider: str
    path: str
    key: str

    def __str__(self) -> str:
        return f"{self.provider}:{self.path}#{self.key}"


def parse_secret_ref(text: str) -> SecretRef:
    provider, separator, rest = text.partition(":")
    path, hash_mark, key = rest.partition("#")
    if not separator or not hash_mark or provider not in {"vault", "development"}:
        raise SecretError("SECRET_REFERENCE_INVALID")
    segments = path.split("/")
    if (
        not _PATH.fullmatch(path)
        or not _KEY.fullmatch(key)
        or any(segment in {"", ".", ".."} for segment in segments)
    ):
        raise SecretError("SECRET_REFERENCE_INVALID")
    return SecretRef(provider=provider, path=path, key=key)


def require_tenant_scope(ref: SecretRef, organization_id: uuid.UUID, prefix: str) -> None:
    """A tenant may only reference secrets under ``<prefix>/<its organization id>/``."""
    if not ref.path.startswith(f"{prefix.strip('/')}/{organization_id}/"):
        raise SecretError("SECRET_REFERENCE_OUT_OF_TENANT_SCOPE")


class SecretProvider(Protocol):
    name: str

    async def fetch(self, ref: SecretRef) -> SecretStr: ...

    async def healthy(self) -> bool: ...


class NoSecretProvider:
    name = "none"

    async def fetch(self, ref: SecretRef) -> SecretStr:
        raise SecretError("SECRET_PROVIDER_NOT_CONFIGURED")

    async def healthy(self) -> bool:
        return True  # nothing configured, nothing to be unhealthy


class DevelopmentSecretProvider:
    """Reads a local JSON file on every lookup. Development and tests only."""

    name = "development"

    def __init__(self, path: str) -> None:
        self._path = Path(path)

    async def fetch(self, ref: SecretRef) -> SecretStr:
        try:
            document = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SecretError("SECRET_PROVIDER_UNAVAILABLE") from exc
        value = document.get(f"{ref.path}#{ref.key}") if isinstance(document, dict) else None
        if not isinstance(value, str) or not value:
            raise SecretError("SECRET_NOT_FOUND")
        return SecretStr(value)

    async def healthy(self) -> bool:
        return self._path.is_file()


class VaultSecretProvider:
    """HashiCorp Vault KV version 2 over its HTTP API."""

    name = "vault"

    def __init__(self, settings: Settings) -> None:
        assert settings.vault_addr is not None
        self._settings = settings
        verify: ssl.SSLContext | bool = True
        if settings.vault_ca_cert_file:
            verify = ssl.create_default_context(cafile=settings.vault_ca_cert_file)
        self._client = httpx.AsyncClient(
            base_url=settings.vault_addr.rstrip("/"),
            timeout=settings.vault_timeout_seconds,
            verify=verify,
            trust_env=False,
            follow_redirects=False,
            proxy=settings.upstream_egress_proxy_url if settings.vault_egress == "proxy" else None,
        )

    def _token(self) -> str:
        if self._settings.vault_token is not None:
            return self._settings.vault_token.get_secret_value()
        assert self._settings.vault_token_file is not None
        try:
            # Read every time: rotated tokens (e.g. Vault Agent sinks) apply at once.
            token = Path(self._settings.vault_token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SecretError("SECRET_PROVIDER_UNAVAILABLE") from exc
        if not token:
            raise SecretError("SECRET_PROVIDER_UNAVAILABLE")
        return token

    def _headers(self) -> dict[str, str]:
        headers = {"X-Vault-Token": self._token(), "Accept": "application/json"}
        if self._settings.vault_namespace:
            headers["X-Vault-Namespace"] = self._settings.vault_namespace
        return headers

    async def fetch(self, ref: SecretRef) -> SecretStr:
        url = f"/v1/{self._settings.vault_kv_mount.strip('/')}/data/{ref.path}"
        try:
            async with self._client.stream("GET", url, headers=self._headers()) as response:
                body = b""
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_VAULT_RESPONSE_BYTES:
                        raise SecretError("SECRET_PROVIDER_RESPONSE_INVALID")
                status = response.status_code
        except SecretError:
            raise
        except httpx.HTTPError as exc:
            raise SecretError("SECRET_PROVIDER_UNAVAILABLE") from exc
        if status == 404:
            raise SecretError("SECRET_NOT_FOUND")
        if status in {401, 403}:
            raise SecretError("SECRET_ACCESS_DENIED")
        if status != 200:
            raise SecretError("SECRET_PROVIDER_UNAVAILABLE")
        try:
            document = json.loads(body)
            value = document["data"]["data"][ref.key]
        except (ValueError, KeyError, TypeError) as exc:
            raise SecretError("SECRET_NOT_FOUND") from exc
        if not isinstance(value, str) or not value or len(value.encode()) > MAX_SECRET_BYTES:
            raise SecretError("SECRET_VALUE_INVALID")
        return SecretStr(value)

    async def healthy(self) -> bool:
        try:
            response = await self._client.get("/v1/sys/health")
        except httpx.HTTPError:
            return False
        # 200 active, 429 unsealed standby, 473 performance standby.
        return response.status_code in {200, 429, 473}

    async def aclose(self) -> None:
        await self._client.aclose()


def build_provider(settings: Settings) -> SecretProvider:
    if settings.secret_provider == "vault":
        return VaultSecretProvider(settings)
    if settings.secret_provider == "development":
        assert settings.development_secrets_file is not None
        return DevelopmentSecretProvider(settings.development_secrets_file)
    return NoSecretProvider()


class SecretCache:
    """Bounded, per-process TTL cache. ``ttl_seconds=0`` disables caching.

    Revoking a binding is effective immediately (the binding is read from the
    database on every call). Rotating a value *inside the provider* takes
    effect within the TTL on every replica.
    """

    def __init__(self, ttl_seconds: int, max_entries: int) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._entries: OrderedDict[str, tuple[float, SecretStr]] = OrderedDict()

    def get(self, key: str) -> SecretStr | None:
        item = self._entries.get(key)
        if item is None:
            return None
        if item[0] <= time.monotonic():
            self._entries.pop(key, None)
            return None
        self._entries.move_to_end(key)
        return item[1]

    def put(self, key: str, value: SecretStr, ttl_seconds: float | None = None) -> None:
        ttl = self._ttl if ttl_seconds is None else ttl_seconds
        if ttl <= 0:
            return
        self._entries[key] = (time.monotonic() + ttl, value)
        self._entries.move_to_end(key)
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)

    def invalidate_prefix(self, prefix: str) -> None:
        for key in [key for key in self._entries if key.startswith(prefix)]:
            self._entries.pop(key, None)

    def __len__(self) -> int:
        return len(self._entries)
