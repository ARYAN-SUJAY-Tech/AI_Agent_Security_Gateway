"""Turn an upstream credential binding into request headers (WP8.1, ADR 0011).

Called immediately before dispatch (and before discovery). Checks, in order:

1. the binding is active and belongs to the upstream's organization;
2. its secret reference is inside the tenant's scope;
3. the destination it was bound to is exactly the destination being called;
4. the secret resolves (through the bounded cache).

Kinds:

* ``bearer``: ``Authorization: Bearer <secret>``;
* ``header``: ``<header_name>: <secret>`` (for API-key style upstreams);
* ``oauth2_client_credentials``: the secret is the client secret. The gateway
  obtains an access token for the upstream (OAuth 2.0 client credentials,
  RFC 8707 ``resource`` indicator) through the same egress policy and limits
  as tool calls, caches it until shortly before expiry, and sends
  ``Authorization: Bearer <access token>``. Inbound agent tokens are never
  used or passed through (I-6).

Every failure is a ``SecretError`` whose ``reason_code`` is safe to audit.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx2
from pydantic import SecretStr

from app.core.config import Settings
from app.database.models import UpstreamCredential
from app.mcp_gateway.destinations import Destination
from app.upstream_secrets.providers import (
    SecretCache,
    SecretError,
    SecretProvider,
    build_provider,
    parse_secret_ref,
    require_tenant_scope,
)

_HEADER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,99}$")
_FORBIDDEN_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
        "trailer",
        "keep-alive",
        "proxy-authorization",
        "cookie",
        "accept",
        "accept-encoding",
        "mcp-method",
        "mcp-name",
        "mcp-protocol-version",
        "mcp-session-id",
        "x-forwarded-for",
        "x-forwarded-host",
        "forwarded",
    }
)
MAX_TOKEN_RESPONSE_BYTES = 65_536
DEFAULT_TOKEN_LIFETIME = 300
TOKEN_EXPIRY_MARGIN = 30


def validate_header_name(name: str) -> str:
    lowered = name.strip().lower()
    if not _HEADER_NAME.fullmatch(lowered) or lowered in _FORBIDDEN_HEADERS:
        raise SecretError("CREDENTIAL_HEADER_NAME_INVALID")
    return lowered


@dataclass(frozen=True)
class ResolvedCredential:
    credential_id: uuid.UUID
    headers: dict[str, str] = field(repr=False)

    def __repr__(self) -> str:  # never print header values
        return f"ResolvedCredential(credential_id={self.credential_id}, headers=<redacted>)"


class CredentialResolver:
    def __init__(self, settings: Settings, provider: SecretProvider | None = None) -> None:
        self._settings = settings
        self.provider = provider or build_provider(settings)
        self._cache = SecretCache(
            settings.secret_cache_ttl_seconds, settings.secret_cache_max_entries
        )
        self._tokens = SecretCache(3_600, settings.secret_cache_max_entries)

    async def secret(self, credential: UpstreamCredential) -> SecretStr:
        ref = parse_secret_ref(credential.secret_ref)
        require_tenant_scope(ref, credential.organization_id, self._settings.secret_path_prefix)
        if ref.provider != self.provider.name:
            raise SecretError("SECRET_PROVIDER_MISMATCH")
        key = f"{credential.organization_id}|{ref}"
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        value = await self.provider.fetch(ref)
        self._cache.put(key, value)
        return value

    async def resolve(
        self, credential: UpstreamCredential, destination: Destination
    ) -> ResolvedCredential:
        if credential.status != "active":
            raise SecretError("CREDENTIAL_REVOKED")
        if credential.destination != str(destination):
            # The upstream moved since the credential was bound: never send it.
            raise SecretError("CREDENTIAL_DESTINATION_MISMATCH")
        secret = await self.secret(credential)
        if credential.kind == "bearer":
            headers = {"authorization": f"Bearer {secret.get_secret_value()}"}
        elif credential.kind == "header":
            assert credential.header_name is not None
            headers = {validate_header_name(credential.header_name): secret.get_secret_value()}
        elif credential.kind == "oauth2_client_credentials":
            token = await self._access_token(credential, secret)
            headers = {"authorization": f"Bearer {token.get_secret_value()}"}
        else:  # pragma: no cover - constrained by the database
            raise SecretError("CREDENTIAL_KIND_UNSUPPORTED")
        return ResolvedCredential(credential.id, headers)

    async def _access_token(self, credential: UpstreamCredential, secret: SecretStr) -> SecretStr:
        fingerprint = hashlib.sha256(secret.get_secret_value().encode()).hexdigest()[:16]
        key = f"{credential.id}|{fingerprint}"
        cached = self._tokens.get(key)
        if cached is not None:
            return cached
        from app.mcp_gateway.upstream import (
            DestinationPolicy,
            GatewayTransport,
            InvocationTrace,
            UpstreamEndpointError,
        )

        assert credential.oauth_token_url is not None and credential.oauth_client_id is not None
        try:
            target = await DestinationPolicy(self._settings).prepare(credential.oauth_token_url)
        except UpstreamEndpointError as exc:
            raise SecretError("TOKEN_ENDPOINT_NOT_ALLOWED") from exc
        form = {"grant_type": "client_credentials"}
        if credential.oauth_scope:
            form["scope"] = credential.oauth_scope
        if credential.oauth_resource:
            form["resource"] = credential.oauth_resource
        auth_headers: dict[str, str] = {}
        if credential.oauth_client_auth == "client_secret_basic":
            pair = (
                f"{quote(credential.oauth_client_id, safe='')}:"
                f"{quote(secret.get_secret_value(), safe='')}"
            )
            auth_headers["authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        else:
            form["client_id"] = credential.oauth_client_id
            form["client_secret"] = secret.get_secret_value()

        transport = GatewayTransport(
            target, self._settings, InvocationTrace(), credential_headers=auth_headers
        )
        try:
            async with httpx2.AsyncClient(
                transport=transport,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx2.Timeout(self._settings.mcp_max_timeout_seconds),
            ) as client:
                response = await client.post(
                    credential.oauth_token_url, data=form, headers={"accept": "application/json"}
                )
                body = await response.aread()
        except Exception as exc:  # transport, limit or protocol failure
            raise SecretError("UPSTREAM_TOKEN_UNAVAILABLE") from exc
        if response.status_code != 200 or len(body) > MAX_TOKEN_RESPONSE_BYTES:
            raise SecretError("UPSTREAM_TOKEN_REJECTED")
        try:
            document = json.loads(body)
            token = document["access_token"]
            token_type = str(document.get("token_type", "Bearer")).lower()
            lifetime = int(document.get("expires_in", DEFAULT_TOKEN_LIFETIME))
        except (ValueError, KeyError, TypeError) as exc:
            raise SecretError("UPSTREAM_TOKEN_INVALID") from exc
        if not isinstance(token, str) or not token or len(token) > 8_192 or token_type != "bearer":
            raise SecretError("UPSTREAM_TOKEN_INVALID")
        value = SecretStr(token)
        self._tokens.put(key, value, max(lifetime - TOKEN_EXPIRY_MARGIN, 0))
        return value

    def invalidate(self, credential: UpstreamCredential) -> None:
        """Drop cached values for a binding (rotation or revocation, this process)."""
        self._cache.invalidate_prefix(f"{credential.organization_id}|")
        self._tokens.invalidate_prefix(f"{credential.id}|")

    async def healthy(self) -> bool:
        return await self.provider.healthy()

    @property
    def provider_name(self) -> str:
        return self.provider.name
