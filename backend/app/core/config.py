from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.mcp_gateway.destinations import DestinationError, parse_destination_entry


class Settings(BaseSettings):
    """Validated application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        env_ignore_empty=True,
    )

    app_name: str = Field(default="AI Agent Security Gateway", min_length=1, max_length=120)
    app_env: Literal["local", "test", "staging", "production"] = "local"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    database_url: SecretStr = SecretStr(
        "postgresql+asyncpg://asg:change-me-local-only@localhost:5432/asg"
    )
    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=5, ge=0, le=100)
    db_pool_timeout_seconds: int = Field(default=10, ge=1, le=120)
    db_pool_recycle_seconds: int = Field(default=1800, ge=60, le=86400)
    db_connect_timeout_seconds: int = Field(default=5, ge=1, le=60)

    # How administrators sign in (ADR 0013): your identity provider, or built-in
    # email and password accounts for teams without one.
    admin_login: Literal["oidc", "local"] = "oidc"
    admin_session_hours: int = Field(default=8, ge=1, le=24)
    # Administrator OIDC validation is disabled until all trust parameters are configured.
    admin_oidc_issuer: str | None = Field(default=None, min_length=8, max_length=500)
    admin_oidc_audience: str | None = Field(default=None, min_length=1, max_length=255)
    admin_oidc_jwks_url: str | None = Field(default=None, min_length=8, max_length=1000)
    admin_oidc_allowed_algorithm: Literal["RS256"] = "RS256"
    admin_oidc_jwks_timeout_seconds: int = Field(default=5, ge=1, le=30)
    credential_secret_ttl_days: int = Field(default=90, ge=1, le=365)
    credential_rotation_max_overlap_seconds: int = Field(default=3600, ge=0, le=86400)

    # MCP data-plane and upstream egress controls (see docs/configuration.md).
    # An empty destination allowlist means no upstream is reachable (fail closed).
    upstream_allowed_destinations: list[str] = Field(default_factory=list)
    # Removed in WP6.2; kept only so that a stale setting fails loudly.
    upstream_allowed_hosts: list[str] = Field(default_factory=list)
    # Development-only: permits loopback/RFC 1918/ULA answers. Refused outside local/test.
    upstream_allow_private_networks: bool = False
    # Forward proxy that enforces egress at the network layer. Required in production.
    upstream_egress_proxy_url: str | None = Field(default=None, max_length=500)
    mcp_allowed_hosts: list[str] = Field(default_factory=list)
    mcp_allowed_origins: list[str] = Field(default_factory=list)
    mcp_max_request_body_bytes: int = Field(default=1_048_576, ge=1_024, le=4_194_304)
    mcp_max_response_bytes: int = Field(default=1_048_576, ge=1_024, le=8_388_608)
    mcp_max_response_header_bytes: int = Field(default=32_768, ge=1_024, le=65_536)
    mcp_max_tools_per_page: int = Field(default=200, ge=1, le=500)
    mcp_max_concurrent_calls: int = Field(default=32, ge=1, le=500)
    mcp_max_timeout_seconds: float = Field(default=30.0, gt=0, le=120)
    # HMAC key for opaque tools/list cursors. Required in production so that
    # cursors stay valid across replicas; otherwise a per-process key is used.
    mcp_cursor_secret: SecretStr | None = None
    # Stale "dispatched" invocations are marked outcome-unknown by the reconciler.
    invocation_reconcile_interval_seconds: int = Field(default=60, ge=0, le=3_600)
    invocation_stale_after_seconds: int = Field(default=300, ge=30, le=86_400)
    # Tool governance (Milestone 7, ADR 0010).
    # Scheduled upstream drift re-check; 0 disables the in-process scheduler.
    tool_drift_check_interval_seconds: int = Field(default=3_600, ge=0, le=86_400)
    # Separation of duties for version approval: the approver must differ from
    # the administrator who proposed the version.
    governance_separate_approver: Literal["high_risk", "always", "never"] = "high_risk"
    tool_discovery_max_tools: int = Field(default=500, ge=1, le=2_000)

    # Upstream secrets (Milestone 8, ADR 0011). "none" fails every credentialed
    # upstream closed; "development" reads a local JSON file (local/test only).
    secret_provider: Literal["none", "development", "vault"] = "none"
    development_secrets_file: str | None = Field(default=None, max_length=1000)
    vault_addr: str | None = Field(default=None, max_length=500)
    vault_token: SecretStr | None = None
    vault_token_file: str | None = Field(default=None, max_length=1000)
    vault_namespace: str | None = Field(default=None, max_length=200)
    vault_kv_mount: str = Field(default="secret", pattern=r"^[A-Za-z0-9_-][A-Za-z0-9_./-]{0,99}$")
    vault_ca_cert_file: str | None = Field(default=None, max_length=1000)
    vault_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    # "proxy" sends Vault traffic through the egress proxy, which then allows
    # exactly VAULT_ADDR's origin. Needed when the gateway has no direct route
    # (Docker Compose with an external Vault). "direct" suits Kubernetes, where
    # a NetworkPolicy allows the Vault CIDR.
    vault_egress: Literal["direct", "proxy"] = "direct"
    # Secret references must live under <prefix>/<organization_id>/ (tenant scoping).
    secret_path_prefix: str = Field(default="asg", pattern=r"^[A-Za-z0-9_-][A-Za-z0-9_./-]{0,99}$")
    secret_cache_ttl_seconds: int = Field(default=60, ge=0, le=600)
    secret_cache_max_entries: int = Field(default=1_000, ge=1, le=100_000)

    # Admin web UI (ADR 0012). Served at /admin when built; sign-in uses the
    # customer's OIDC provider with Authorization Code + PKCE (public client).
    admin_ui_dist: str | None = Field(default=None, max_length=1000)
    admin_ui_client_id: str | None = Field(default=None, max_length=255)
    admin_ui_authority: str | None = Field(default=None, max_length=500)
    admin_ui_scopes: str = Field(default="openid profile email", max_length=500)
    # Which token the UI sends to the API: an access token for the gateway API
    # (Okta, Auth0, Entra ID, Keycloak) or the ID token when access tokens are
    # opaque or not issued for this API (then ADMIN_OIDC_AUDIENCE = the UI client ID).
    admin_ui_token: Literal["access_token", "id_token"] = "access_token"
    # Extra authorization-request parameters, e.g. {"audience": "..."} for Auth0.
    admin_ui_extra_auth_params: dict[str, str] = Field(default_factory=dict)
    # Extra identity-provider origins the UI may call (token endpoint on another host).
    admin_ui_connect_sources: list[str] = Field(default_factory=list)

    # Production connectivity (WP8.2).
    upstream_ca_bundle_file: str | None = Field(default=None, max_length=1000)
    upstream_circuit_failure_threshold: int = Field(default=5, ge=1, le=100)
    upstream_circuit_reset_seconds: float = Field(default=30.0, gt=0, le=600)

    request_id_header: str = Field(default="X-Request-ID", min_length=1, max_length=64)
    correlation_id_header: str = Field(default="X-Correlation-ID", min_length=1, max_length=64)

    @field_validator("admin_oidc_issuer", "admin_oidc_jwks_url")
    @classmethod
    def validate_oidc_urls(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        parsed = urlparse(value)
        local_http = parsed.scheme == "http" and parsed.hostname in {
            "localhost",
            "127.0.0.1",
            "::1",
        }
        if parsed.scheme != "https" and not local_http:
            raise ValueError(
                "OIDC issuer and JWKS URL must use HTTPS (HTTP is allowed only for localhost)"
            )
        if not parsed.netloc:
            raise ValueError("OIDC URL must include a host")
        return value

    @field_validator("request_id_header", "correlation_id_header")
    @classmethod
    def validate_header_name(cls, value: str) -> str:
        if not value.replace("-", "").isalnum():
            raise ValueError("Header names may contain only ASCII letters, digits, and hyphens")
        return value

    @model_validator(mode="after")
    def validate_header_names_are_distinct(self) -> "Settings":
        if self.request_id_header.lower() == self.correlation_id_header.lower():
            raise ValueError("Request ID and correlation ID headers must be different")
        if self.app_env == "production" and (
            not self.mcp_allowed_hosts or not self.mcp_allowed_origins
        ):
            raise ValueError(
                "Production MCP deployments require explicit allowed hosts and origins"
            )
        self._validate_egress()
        self._validate_secrets()
        if self.app_env == "production" and self.governance_separate_approver == "never":
            raise ValueError(
                "Production requires separation of duties for at least high-risk tool approvals"
            )
        return self

    def _validate_egress(self) -> None:
        development = self.app_env in {"local", "test"}
        if self.upstream_allowed_hosts:
            raise ValueError(
                "UPSTREAM_ALLOWED_HOSTS was replaced by UPSTREAM_ALLOWED_DESTINATIONS "
                '(exact scheme://host[:port] entries, e.g. ["https://mcp.vendor.example"])'
            )
        if self.upstream_allow_private_networks and not development:
            raise ValueError(
                "UPSTREAM_ALLOW_PRIVATE_NETWORKS is a development-only exception and is "
                "refused outside local/test environments"
            )
        for entry in self.upstream_allowed_destinations:
            try:
                destination = parse_destination_entry(entry)
            except DestinationError as exc:
                raise ValueError(f"Invalid upstream destination entry: {exc}") from exc
            if destination.scheme != "https" and not development:
                raise ValueError("Plain-HTTP upstream destinations are allowed only in local/test")
        if self.upstream_egress_proxy_url is not None:
            proxy = urlparse(self.upstream_egress_proxy_url)
            if proxy.scheme not in {"http", "https"} or not proxy.hostname:
                raise ValueError("UPSTREAM_EGRESS_PROXY_URL must be an http(s) proxy URL")
            if proxy.username or proxy.password or proxy.query or proxy.fragment:
                raise ValueError("UPSTREAM_EGRESS_PROXY_URL must not contain credentials")
        if self.app_env == "production":
            if self.upstream_egress_proxy_url is None:
                raise ValueError("Production requires UPSTREAM_EGRESS_PROXY_URL (enforced egress)")
            secret = self.mcp_cursor_secret
            if secret is None or len(secret.get_secret_value()) < 32:
                raise ValueError("Production requires MCP_CURSOR_SECRET of at least 32 characters")
        if self.invocation_stale_after_seconds <= self.mcp_max_timeout_seconds:
            raise ValueError("INVOCATION_STALE_AFTER_SECONDS must exceed MCP_MAX_TIMEOUT_SECONDS")

    def _validate_secrets(self) -> None:
        development = self.app_env in {"local", "test"}
        if self.secret_provider == "development" and not development:
            raise ValueError("SECRET_PROVIDER=development is refused outside local/test")
        if self.secret_provider == "development" and not self.development_secrets_file:
            raise ValueError("SECRET_PROVIDER=development requires DEVELOPMENT_SECRETS_FILE")
        if self.secret_provider == "vault":
            if not self.vault_addr:
                raise ValueError("SECRET_PROVIDER=vault requires VAULT_ADDR")
            vault = urlparse(self.vault_addr)
            # Plain HTTP only for local/test (e.g. the Compose evaluation Vault).
            if vault.scheme != "https" and not (development and vault.scheme == "http"):
                raise ValueError("VAULT_ADDR must use HTTPS (plain HTTP only in local/test)")
            if vault.username or vault.password or vault.query or vault.fragment:
                raise ValueError("VAULT_ADDR must not contain credentials, query or fragment")
            if (self.vault_token is None) == (self.vault_token_file is None):
                raise ValueError("Set exactly one of VAULT_TOKEN or VAULT_TOKEN_FILE")
            if self.app_env == "production" and self.vault_token is not None:
                raise ValueError("Production must read the Vault token from VAULT_TOKEN_FILE")
            if self.vault_egress == "proxy" and self.upstream_egress_proxy_url is None:
                raise ValueError("VAULT_EGRESS=proxy requires UPSTREAM_EGRESS_PROXY_URL")

    @property
    def sqlalchemy_database_url(self) -> str:
        return self.database_url.get_secret_value()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
