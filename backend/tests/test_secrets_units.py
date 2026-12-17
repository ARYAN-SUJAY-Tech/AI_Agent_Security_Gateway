"""Milestone 8 unit tests: secret references, providers, resolver, breaker (no database)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import socket
import uuid
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any

import pytest
import uvicorn
from pydantic import SecretStr, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from app.core.config import Settings
from app.mcp_gateway.circuit import CircuitBreaker
from app.mcp_gateway.destinations import Destination
from app.mcp_gateway.upstream import (
    DestinationPolicy,
    InvocationTrace,
    UpstreamCallError,
    call_upstream_tool,
)
from app.upstream_secrets.providers import (
    DevelopmentSecretProvider,
    SecretCache,
    SecretError,
    VaultSecretProvider,
    parse_secret_ref,
    require_tenant_scope,
)
from app.upstream_secrets.resolver import CredentialResolver, validate_header_name

ORG = uuid.UUID("11111111-1111-1111-1111-111111111111")
CANARY = "canary-SECRET-7f3a9c"


@contextlib.asynccontextmanager
async def serve(app: Any) -> AsyncIterator[int]:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="critical", lifespan="off", ws="none"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    while not server.started:
        await asyncio.sleep(0.01)
    try:
        yield port
    finally:
        server.should_exit = True
        with contextlib.suppress(Exception):
            await asyncio.wait_for(task, 5)
        sock.close()


# --- references ----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "vault:asg/11111111-1111-1111-1111-111111111111/billing#token",
        "development:asg/x/y#api_key",
    ],
)
def test_valid_references(text):
    assert str(parse_secret_ref(text)) == text


@pytest.mark.parametrize(
    "text",
    [
        "asg/x#token",  # no provider
        "aws:asg/x#token",  # unknown provider
        "vault:asg/x",  # no key
        "vault:/asg/x#k",  # absolute path
        "vault:asg/../other#k",  # traversal
        "vault:asg//x#k",  # empty segment
        "vault:asg/x#bad key",
        "vault:asg/x y#k",
    ],
)
def test_invalid_references(text):
    with pytest.raises(SecretError, match="SECRET_REFERENCE_INVALID"):
        parse_secret_ref(text)


def test_tenant_scope_is_enforced():
    own = parse_secret_ref(f"vault:asg/{ORG}/billing#token")
    require_tenant_scope(own, ORG, "asg")
    other = parse_secret_ref(f"vault:asg/{uuid.uuid4()}/billing#token")
    with pytest.raises(SecretError, match="OUT_OF_TENANT_SCOPE"):
        require_tenant_scope(other, ORG, "asg")
    sneaky = parse_secret_ref(f"vault:asg/{ORG}x/billing#token")
    with pytest.raises(SecretError, match="OUT_OF_TENANT_SCOPE"):
        require_tenant_scope(sneaky, ORG, "asg")


# --- cache -----------------------------------------------------------------------


def test_cache_ttl_bound_and_invalidation(monkeypatch):
    now = [100.0]
    monkeypatch.setattr("app.upstream_secrets.providers.time.monotonic", lambda: now[0])
    cache = SecretCache(ttl_seconds=60, max_entries=2)
    cache.put("a|1", SecretStr("x"))
    assert cache.get("a|1").get_secret_value() == "x"
    now[0] += 61
    assert cache.get("a|1") is None  # expired
    for key in ("a|1", "a|2", "b|3"):
        cache.put(key, SecretStr(key))
    assert len(cache) == 2 and cache.get("a|1") is None  # oldest evicted
    cache.invalidate_prefix("a|")
    assert cache.get("a|2") is None and cache.get("b|3") is not None
    disabled = SecretCache(ttl_seconds=0, max_entries=10)
    disabled.put("k", SecretStr("v"))
    assert disabled.get("k") is None


def test_secret_values_never_print():
    resolved_repr = repr(SecretStr(CANARY))
    assert CANARY not in resolved_repr and CANARY not in str(SecretStr(CANARY))


# --- development provider -------------------------------------------------------


async def test_development_provider(tmp_path):
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({f"asg/{ORG}/billing#token": CANARY}))
    provider = DevelopmentSecretProvider(str(path))
    value = await provider.fetch(parse_secret_ref(f"development:asg/{ORG}/billing#token"))
    assert value.get_secret_value() == CANARY
    with pytest.raises(SecretError, match="SECRET_NOT_FOUND"):
        await provider.fetch(parse_secret_ref(f"development:asg/{ORG}/billing#other"))
    path.unlink()
    with pytest.raises(SecretError, match="SECRET_PROVIDER_UNAVAILABLE"):
        await provider.fetch(parse_secret_ref(f"development:asg/{ORG}/billing#token"))
    assert await provider.healthy() is False


# --- Vault provider (fake Vault HTTP API) ------------------------------------------


class FakeVault:
    def __init__(self) -> None:
        self.data: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, str]] = []
        self.status_override: int | None = None
        self.oversize = False

    def app(self) -> Starlette:
        async def read(request: Request) -> Response:
            self.requests.append(dict(request.headers))
            if self.status_override:
                return JSONResponse({"errors": []}, status_code=self.status_override)
            if request.headers.get("x-vault-token") != "vault-token":
                return JSONResponse({"errors": ["permission denied"]}, status_code=403)
            path = request.path_params["path"]
            if self.oversize:
                return Response(b"x" * 70_000, media_type="application/json")
            if path not in self.data:
                return JSONResponse({"errors": []}, status_code=404)
            return JSONResponse({"data": {"data": self.data[path], "metadata": {"version": 1}}})

        async def health(_request: Request) -> Response:
            return JSONResponse({"initialized": True}, status_code=self.status_override or 200)

        return Starlette(
            routes=[
                Route("/v1/secret/data/{path:path}", read),
                Route("/v1/sys/health", health),
            ]
        )


@pytest.fixture
async def vault(tmp_path):
    fake = FakeVault()
    async with serve(fake.app()) as port:
        token_file = tmp_path / "token"
        token_file.write_text("vault-token\n")
        settings = Settings(
            app_env="test",
            secret_provider="vault",
            vault_addr=f"http://127.0.0.1:{port}",
            vault_token_file=str(token_file),
            vault_namespace="tenant-ns",
        )
        provider = VaultSecretProvider(settings)
        yield fake, provider, token_file
        await provider.aclose()


async def test_vault_reads_kv_v2_with_namespace(vault):
    fake, provider, _ = vault
    fake.data[f"asg/{ORG}/billing"] = {"token": CANARY}
    value = await provider.fetch(parse_secret_ref(f"vault:asg/{ORG}/billing#token"))
    assert value.get_secret_value() == CANARY
    assert fake.requests[-1]["x-vault-namespace"] == "tenant-ns"
    assert await provider.healthy() is True


@pytest.mark.parametrize(
    ("setup", "code"),
    [
        ({"status_override": 404}, "SECRET_NOT_FOUND"),
        ({"status_override": 403}, "SECRET_ACCESS_DENIED"),
        ({"status_override": 503}, "SECRET_PROVIDER_UNAVAILABLE"),
        ({"oversize": True}, "SECRET_PROVIDER_RESPONSE_INVALID"),
    ],
)
async def test_vault_failures_are_classified(vault, setup, code):
    fake, provider, _ = vault
    fake.data[f"asg/{ORG}/billing"] = {"token": CANARY}
    for key, value in setup.items():
        setattr(fake, key, value)
    with pytest.raises(SecretError) as excinfo:
        await provider.fetch(parse_secret_ref(f"vault:asg/{ORG}/billing#token"))
    assert excinfo.value.reason_code == code
    assert CANARY not in str(excinfo.value)


async def test_vault_missing_key_and_rotated_token_file(vault):
    fake, provider, token_file = vault
    fake.data[f"asg/{ORG}/billing"] = {"other": "x"}
    with pytest.raises(SecretError, match="SECRET_NOT_FOUND"):
        await provider.fetch(parse_secret_ref(f"vault:asg/{ORG}/billing#token"))
    token_file.write_text("revoked-token")  # token rotated: read on every request
    with pytest.raises(SecretError, match="SECRET_ACCESS_DENIED"):
        await provider.fetch(parse_secret_ref(f"vault:asg/{ORG}/billing#other"))


async def test_vault_unreachable_fails_closed(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    token = tmp_path / "t"
    token.write_text("x")
    provider = VaultSecretProvider(
        Settings(
            app_env="test",
            secret_provider="vault",
            vault_addr=f"http://127.0.0.1:{port}",
            vault_token_file=str(token),
        )
    )
    with pytest.raises(SecretError, match="SECRET_PROVIDER_UNAVAILABLE"):
        await provider.fetch(parse_secret_ref(f"vault:asg/{ORG}/x#k"))
    assert await provider.healthy() is False
    await provider.aclose()


# --- resolver -----------------------------------------------------------------------


def _binding(**overrides: Any) -> Any:
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "organization_id": ORG,
        "kind": "bearer",
        "secret_ref": f"development:asg/{ORG}/billing#token",
        "header_name": None,
        "oauth_token_url": None,
        "oauth_client_id": None,
        "oauth_scope": None,
        "oauth_resource": None,
        "oauth_client_auth": None,
        "destination": "https://tools.example.com:443",
        "status": "active",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture
def secrets_file(tmp_path):
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({f"asg/{ORG}/billing#token": CANARY}))
    return path


def _resolver(secrets_file: Any, **overrides: Any) -> CredentialResolver:
    values: dict[str, Any] = {
        "app_env": "test",
        "secret_provider": "development",
        "development_secrets_file": str(secrets_file),
    }
    values.update(overrides)
    return CredentialResolver(Settings(**values))


DEST = Destination("https", "tools.example.com", 443)


async def test_bearer_and_header_credentials(secrets_file):
    resolver = _resolver(secrets_file)
    resolved = await resolver.resolve(_binding(), DEST)
    assert resolved.headers == {"authorization": f"Bearer {CANARY}"}
    assert CANARY not in repr(resolved)
    header = await resolver.resolve(_binding(kind="header", header_name="X-Api-Key"), DEST)
    assert header.headers == {"x-api-key": CANARY}


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"status": "revoked"}, "CREDENTIAL_REVOKED"),
        ({"destination": "https://tools.example.com:8443"}, "CREDENTIAL_DESTINATION_MISMATCH"),
        ({"secret_ref": f"development:asg/{uuid.uuid4()}/billing#token"}, "OUT_OF_TENANT_SCOPE"),
        ({"secret_ref": f"vault:asg/{ORG}/billing#token"}, "SECRET_PROVIDER_MISMATCH"),
    ],
)
async def test_resolver_refuses_unsafe_bindings(secrets_file, overrides, code):
    with pytest.raises(SecretError, match=code):
        await _resolver(secrets_file).resolve(_binding(**overrides), DEST)


async def test_no_provider_fails_closed():
    resolver = CredentialResolver(Settings(app_env="test"))
    binding = _binding(secret_ref=f"vault:asg/{ORG}/billing#token")
    with pytest.raises(SecretError, match="SECRET_PROVIDER_MISMATCH|NOT_CONFIGURED"):
        await resolver.resolve(binding, DEST)


@pytest.mark.parametrize(
    "name", ["Host", "content-length", "Cookie", "Mcp-Method", "bad name", "x" * 101]
)
def test_forbidden_injection_headers(name):
    with pytest.raises(SecretError):
        validate_header_name(name)


async def test_cache_serves_until_invalidated(secrets_file):
    resolver = _resolver(secrets_file, secret_cache_ttl_seconds=60)
    binding = _binding()
    await resolver.resolve(binding, DEST)
    secrets_file.write_text(json.dumps({f"asg/{ORG}/billing#token": "rotated-value"}))
    cached = await resolver.resolve(binding, DEST)
    assert cached.headers["authorization"] == f"Bearer {CANARY}"  # within TTL
    resolver.invalidate(binding)
    fresh = await resolver.resolve(binding, DEST)
    assert fresh.headers["authorization"] == "Bearer rotated-value"


# --- OAuth 2.0 client credentials ----------------------------------------------------


class TokenEndpoint:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.status = 200

    def app(self) -> Starlette:
        async def token(request: Request) -> Response:
            form = dict(await request.form())
            self.requests.append({"headers": dict(request.headers), "form": form})
            if self.status != 200:
                return JSONResponse({"error": "invalid_client"}, status_code=self.status)
            return JSONResponse(
                {
                    "access_token": f"access-{len(self.requests)}",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                }
            )

        return Starlette(routes=[Route("/oauth/token", token, methods=["POST"])])


@pytest.mark.parametrize("client_auth", ["client_secret_basic", "client_secret_post"])
async def test_oauth_client_credentials_flow(secrets_file, client_auth):
    endpoint = TokenEndpoint()
    async with serve(endpoint.app()) as port:
        resolver = _resolver(
            secrets_file,
            upstream_allowed_destinations=[f"http://127.0.0.1:{port}"],
            upstream_allow_private_networks=True,
        )
        binding = _binding(
            kind="oauth2_client_credentials",
            oauth_token_url=f"http://127.0.0.1:{port}/oauth/token",
            oauth_client_id="gateway-client",
            oauth_scope="invoices.read",
            oauth_resource="https://tools.example.com/mcp",
            oauth_client_auth=client_auth,
        )
        first = await resolver.resolve(binding, DEST)
        second = await resolver.resolve(binding, DEST)
    assert first.headers == second.headers == {"authorization": "Bearer access-1"}
    assert len(endpoint.requests) == 1  # token cached until near expiry
    request = endpoint.requests[0]
    assert request["form"]["grant_type"] == "client_credentials"
    assert request["form"]["resource"] == "https://tools.example.com/mcp"
    assert request["form"]["scope"] == "invoices.read"
    if client_auth == "client_secret_basic":
        decoded = base64.b64decode(request["headers"]["authorization"].split()[1]).decode()
        assert decoded == f"gateway-client:{CANARY}"
        assert "client_secret" not in request["form"]
    else:
        assert request["form"]["client_secret"] == CANARY


async def test_oauth_failures_fail_closed(secrets_file):
    endpoint = TokenEndpoint()
    endpoint.status = 401
    async with serve(endpoint.app()) as port:
        binding = _binding(
            kind="oauth2_client_credentials",
            oauth_token_url=f"http://127.0.0.1:{port}/oauth/token",
            oauth_client_id="gateway-client",
            oauth_client_auth="client_secret_basic",
        )
        allowed = _resolver(
            secrets_file,
            upstream_allowed_destinations=[f"http://127.0.0.1:{port}"],
            upstream_allow_private_networks=True,
        )
        with pytest.raises(SecretError, match="UPSTREAM_TOKEN_REJECTED"):
            await allowed.resolve(binding, DEST)
        not_allowlisted = _resolver(secrets_file)
        with pytest.raises(SecretError, match="TOKEN_ENDPOINT_NOT_ALLOWED"):
            await not_allowlisted.resolve(binding, DEST)


# --- circuit breaker ---------------------------------------------------------------


def test_circuit_breaker_opens_half_opens_and_closes():
    now = [0.0]
    breaker = CircuitBreaker(threshold=3, reset_seconds=10, clock=lambda: now[0])
    for _ in range(2):
        assert breaker.allow("u")
        breaker.record("u", transport_failure=True)
    assert breaker.allow("u")
    breaker.record("u", transport_failure=True)  # third failure opens
    assert breaker.is_open("u") and not breaker.allow("u")
    now[0] = 11
    assert breaker.allow("u")  # one half-open trial
    assert not breaker.allow("u")  # and only one
    breaker.record("u", transport_failure=True)  # trial failed: open again
    assert not breaker.allow("u")
    now[0] = 22
    assert breaker.allow("u")
    breaker.record("u", transport_failure=False)  # trial succeeded: closed
    assert not breaker.is_open("u") and breaker.allow("u")


def test_tool_errors_do_not_trip_the_breaker():
    breaker = CircuitBreaker(threshold=1, reset_seconds=10)
    breaker.record("u", transport_failure=False)
    assert breaker.allow("u")


# --- settings ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "message"),
    [
        (
            {
                "app_env": "staging",
                "secret_provider": "development",
                "development_secrets_file": "x",
            },
            "refused",
        ),
        ({"app_env": "test", "secret_provider": "development"}, "DEVELOPMENT_SECRETS_FILE"),
        ({"app_env": "test", "secret_provider": "vault", "vault_token": "t"}, "VAULT_ADDR"),
        (
            {"app_env": "test", "secret_provider": "vault", "vault_addr": "https://v.example"},
            "exactly one",
        ),
        (
            {
                "app_env": "staging",
                "secret_provider": "vault",
                "vault_addr": "http://127.0.0.1:8200",
                "vault_token": "t",
            },
            "HTTPS",
        ),
        (
            {
                "app_env": "staging",
                "secret_provider": "vault",
                "vault_addr": "http://vault.internal:8200",
                "vault_token": "t",
            },
            "HTTPS",
        ),
    ],
)
def test_secret_settings_are_validated(values, message):
    with pytest.raises(ValidationError, match=message):
        Settings(**values)


def test_production_requires_vault_token_file():
    base = {
        "app_env": "production",
        "mcp_allowed_hosts": ["gateway.example.com:443"],
        "mcp_allowed_origins": ["https://console.example.com"],
        "upstream_egress_proxy_url": "http://egress-proxy:3128",
        "mcp_cursor_secret": "c" * 40,
        "secret_provider": "vault",
        "vault_addr": "https://vault.example.com",
    }
    with pytest.raises(ValidationError, match="VAULT_TOKEN_FILE"):
        Settings(**base, vault_token="t")
    assert Settings(**base, vault_token_file="/run/secrets/vault-token").secret_provider == "vault"


# --- egress proxy outage ---------------------------------------------------------------


async def test_egress_proxy_outage_fails_closed_without_reaching_upstream():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        dead_port = probe.getsockname()[1]
    settings = Settings(
        app_env="test",
        upstream_allowed_destinations=["https://tools.example.com"],
        upstream_egress_proxy_url=f"http://127.0.0.1:{dead_port}",
    )
    target = await DestinationPolicy(settings).prepare("https://tools.example.com/mcp")
    with pytest.raises(UpstreamCallError) as excinfo:
        await call_upstream_tool(
            target, "ok", {}, settings=settings, timeout_seconds=5, trace=InvocationTrace()
        )
    assert excinfo.value.state == "failed"


def test_plain_http_vault_allowed_only_in_local_and_test():
    for environment in ("local", "test"):
        settings = Settings(
            app_env=environment,
            secret_provider="vault",
            vault_addr="http://vault:8200",
            vault_token_file="/run/vault/token",
        )
        assert settings.vault_addr == "http://vault:8200"


# --- Vault through the egress proxy (Compose with an external Vault) -------------------


@pytest.mark.parametrize("egress", ["proxy", "direct"])
async def test_vault_egress_proxy_routing(tmp_path, egress):
    """VAULT_ADDR names a host that doesn't resolve, so a read succeeds only via the proxy.

    The fake Vault also plays the forward proxy: a proxied plain-HTTP request
    arrives in absolute form and is routed by path.
    """
    fake = FakeVault()
    fake.data[f"asg/{ORG}/billing"] = {"token": CANARY}
    token = tmp_path / "token"
    token.write_text("vault-token")
    async with serve(fake.app()) as port:
        provider = VaultSecretProvider(
            Settings(
                app_env="test",
                secret_provider="vault",
                vault_addr="http://vault.invalid:8200",
                vault_token_file=str(token),
                vault_egress=egress,
                upstream_egress_proxy_url=f"http://127.0.0.1:{port}",
            )
        )
        try:
            ref = parse_secret_ref(f"vault:asg/{ORG}/billing#token")
            if egress == "proxy":
                assert (await provider.fetch(ref)).get_secret_value() == CANARY
            else:
                with pytest.raises(SecretError, match="SECRET_PROVIDER_UNAVAILABLE"):
                    await provider.fetch(ref)
        finally:
            await provider.aclose()


def test_vault_egress_proxy_requires_the_proxy():
    with pytest.raises(
        ValidationError, match="VAULT_EGRESS=proxy requires UPSTREAM_EGRESS_PROXY_URL"
    ):
        Settings(
            app_env="test",
            secret_provider="vault",
            vault_addr="https://vault.example.com",
            vault_token_file="/run/vault/token",
            vault_egress="proxy",
        )


def test_egress_rules_allow_exactly_the_vault_origin_when_proxied():
    from app.cli.render_egress_config import load_destinations, render, vault_destination

    upstreams = load_destinations('["https://mcp.vendor.example"]', allow_plain_http=False)
    assert (
        vault_destination("https://vault.acme.example:8200", "direct", allow_plain_http=False)
        is None
    )
    assert (
        vault_destination("https://vault.acme.example:8200", None, allow_plain_http=False) is None
    )
    vault = vault_destination("https://vault.acme.example:8200", "proxy", allow_plain_http=False)
    assert vault is not None
    rules = render([*upstreams, vault])
    assert "dstdomain vault.acme.example" in rules and "port 8200" in rules
    assert "dstdomain mcp.vendor.example" in rules
    for bad in ("http://vault.acme.example", "https://vault.acme.example/v1", "", None):
        with pytest.raises(SystemExit):
            vault_destination(bad, "proxy", allow_plain_http=False)
