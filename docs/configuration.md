# Configuration reference

Settings are read from environment variables (case-insensitive) and from a
`.env` file in the working directory. Empty values are ignored. Validation
runs at startup, and an invalid configuration stops the process. The source
of truth is `backend/app/core/config.py`.

## Application and database

| Variable | Default | Notes |
|---|---|---|
| `APP_NAME` | `AI Agent Security Gateway` | |
| `APP_ENV` | `local` | `local`, `test`, `staging` or `production`. Production disables the OpenAPI UI and enforces the rules marked **prod** below. |
| `LOG_LEVEL` | `INFO` | |
| `DATABASE_URL` | local placeholder | `postgresql+asyncpg://...`. Treated as a secret. |
| `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` | `5` / `5` | Bounded. |
| `DB_POOL_TIMEOUT_SECONDS` / `DB_POOL_RECYCLE_SECONDS` / `DB_CONNECT_TIMEOUT_SECONDS` | `10` / `1800` / `5` | |
| `REQUEST_ID_HEADER` / `CORRELATION_ID_HEADER` | `X-Request-ID` / `X-Correlation-ID` | Must differ. |

## Administrator identity (Milestone 3)

| Variable | Default | Notes |
|---|---|---|
| `ADMIN_LOGIN` | `oidc` | `oidc`: your identity provider. `local`: built-in email and password accounts (ADR 0013). Only the selected method is accepted. |
| `ADMIN_SESSION_HOURS` | `8` | Lifetime of a built-in sign-in session, 1–24. |
| `ADMIN_OIDC_ISSUER`, `ADMIN_OIDC_AUDIENCE`, `ADMIN_OIDC_JWKS_URL` | unset | With `ADMIN_LOGIN=oidc`, all three are required for the control plane; until then it fails closed. HTTPS only, except for localhost. |
| `ADMIN_OIDC_ALLOWED_ALGORITHM` | `RS256` | Only RS256 is accepted. |
| `ADMIN_OIDC_JWKS_TIMEOUT_SECONDS` | `5` | |
| `CREDENTIAL_SECRET_TTL_DAYS` | `90` | |
| `CREDENTIAL_ROTATION_MAX_OVERLAP_SECONDS` | `3600` | |

## Admin console (ADR 0012)

Provider setup: [admin-ui.md](admin-ui.md).

| Variable | Default | Notes |
|---|---|---|
| `ADMIN_UI_CLIENT_ID` | unset | Public (SPA) OIDC client for the console at `/admin`. The console is off until set. |
| `ADMIN_UI_AUTHORITY` | `ADMIN_OIDC_ISSUER` | Issuer the browser signs in with. |
| `ADMIN_UI_SCOPES` | `openid profile email` | |
| `ADMIN_UI_TOKEN` | `access_token` | `access_token` or `id_token`. With `id_token`, `ADMIN_OIDC_AUDIENCE` must equal the client ID. |
| `ADMIN_UI_EXTRA_AUTH_PARAMS` | `{}` | JSON object, e.g. `{"audience": "..."}` for Auth0. |
| `ADMIN_UI_CONNECT_SOURCES` | `[]` | JSON list of extra IdP origins allowed by the console's CSP. |
| `ADMIN_UI_DIST` | image or `admin-ui/dist` | Location of the built console; rarely needed. |

## MCP ingress (`/mcp`)

| Variable | Default | Notes |
|---|---|---|
| `MCP_ALLOWED_HOSTS` | loopback in non-production | JSON array of host names as clients send them, e.g. `["gateway.example.com"]`. A default port (`:443`, `:80`) is equivalent to none; other ports must be listed. **prod**: required. |
| `MCP_ALLOWED_ORIGINS` | loopback in non-production | JSON array. **prod**: required; no wildcards. |
| `MCP_MAX_REQUEST_BODY_BYTES` | `1048576` | 1 KiB–4 MiB. |
| `MCP_MAX_TOOLS_PER_PAGE` | `200` | Page size for `tools/list`. |
| `MCP_CURSOR_SECRET` | per-process random | HMAC key for `tools/list` cursors. **prod**: required, ≥ 32 characters, identical on every replica. |

## Upstream egress (ADR 0007)

| Variable | Default | Notes |
|---|---|---|
| `UPSTREAM_ALLOWED_DESTINATIONS` | `[]` | JSON array of exact `scheme://host[:port]` origins, e.g. `["https://mcp.vendor.example", "https://tools.example.com:8443"]`. HTTPS defaults to port 443. No paths, userinfo or ambiguous numeric hosts. An empty list means no upstream is reachable. `http://` entries are accepted only in `local`/`test`. |
| `UPSTREAM_EGRESS_PROXY_URL` | unset | `http(s)://host:port` of the egress proxy, without credentials. When set, every upstream request goes through it and the gateway performs no DNS resolution itself. **prod**: required. |
| `UPSTREAM_ALLOW_PRIVATE_NETWORKS` | `false` | Development-only exception for loopback, RFC 1918 and ULA answers. Metadata, link-local and special-purpose ranges stay blocked. Refused at startup outside `local`/`test`. |
| `UPSTREAM_ALLOWED_HOSTS` | — | **Removed.** Setting it stops startup with a pointer to `UPSTREAM_ALLOWED_DESTINATIONS`. |

## Upstream call limits (ADR 0008)

| Variable | Default | Notes |
|---|---|---|
| `MCP_MAX_TIMEOUT_SECONDS` | `30` | Upper bound on the total deadline for one call (connect, handshake, call and slot wait). The per-tool `timeout_ms` applies if lower. |
| `MCP_MAX_RESPONSE_BYTES` | `1048576` | Limit on decoded body bytes per upstream response, counted while streaming. It also caps each SSE event. |
| `MCP_MAX_RESPONSE_HEADER_BYTES` | `32768` | Limit on response header size. httpcore2 also rejects header blocks over 100 KiB. |
| `MCP_MAX_CONCURRENT_CALLS` | `32` | Per-process concurrency slots. Waiting for a slot is bounded by the call deadline. |

## Invocation reconciler (ADR 0008)

| Variable | Default | Notes |
|---|---|---|
| `INVOCATION_RECONCILE_INTERVAL_SECONDS` | `60` | How often stale dispatches are reconciled. `0` disables the in-process loop; then run a reconciler elsewhere. |
| `INVOCATION_STALE_AFTER_SECONDS` | `300` | A `tool.dispatch` with no terminal event after this long is marked `unknown`. Must exceed `MCP_MAX_TIMEOUT_SECONDS`. |

## Tool governance (ADR 0010)

| Variable | Default | Notes |
|---|---|---|
| `TOOL_DRIFT_CHECK_INTERVAL_SECONDS` | `3600` | Scheduled re-discovery of every active upstream, to detect definition drift. `0` disables the in-process scheduler; on-demand `discover-tools` still works. A PostgreSQL advisory lock lets only one replica run it at a time. |
| `GOVERNANCE_SEPARATE_APPROVER` | `high_risk` | `high_risk`: for `high` and `critical` tools, the approver must differ from the proposer. `always`: for all tools. `never`: off, and refused in production. |
| `TOOL_DISCOVERY_MAX_TOOLS` | `500` | Upper bound on tools read per discovery, across pages. A listing cut at this bound is marked incomplete, and missing tools are not quarantined. |

## Upstream secrets (ADR 0011)

| Variable | Default | Notes |
|---|---|---|
| `SECRET_PROVIDER` | `none` | `vault`, `development` (refused outside local/test) or `none`. With `none`, credentialed upstreams fail closed. |
| `VAULT_ADDR` | unset | Required for `vault`. HTTPS; plain `http://` is accepted only in local/test, for example the Compose evaluation Vault at `http://vault:8200`. |
| `VAULT_TOKEN_FILE` | unset | Path to a file holding the Vault token. It is re-read on every lookup, so it works with Vault Agent sinks. **prod**: required (not `VAULT_TOKEN`). |
| `VAULT_TOKEN` | unset | Local/test convenience only; set exactly one of `VAULT_TOKEN` and `VAULT_TOKEN_FILE`. |
| `VAULT_NAMESPACE` | unset | Vault Enterprise / HCP namespace. |
| `VAULT_KV_MOUNT` | `secret` | The KV v2 mount. |
| `VAULT_CA_CERT_FILE` | unset | Private CA for the Vault server. |
| `VAULT_TIMEOUT_SECONDS` | `5` | |
| `VAULT_EGRESS` | `direct` | `proxy` sends Vault traffic through the egress proxy, which then allows exactly the `VAULT_ADDR` origin (never added to the upstream allowlist). Use it with Docker Compose and an external Vault, whose address must be public. Requires `UPSTREAM_EGRESS_PROXY_URL`. |
| `SECRET_PATH_PREFIX` | `asg` | References must live under `<prefix>/<organization_id>/`. |
| `SECRET_CACHE_TTL_SECONDS` | `60` | Per-process cache for secret values (0 to 600; 0 disables). Rotation inside Vault takes effect within this TTL. |
| `SECRET_CACHE_MAX_ENTRIES` | `1000` | |
| `DEVELOPMENT_SECRETS_FILE` | unset | JSON `{"<path>#<key>": "value"}` for the development provider. |

## Production connectivity (ADR 0011)

| Variable | Default | Notes |
|---|---|---|
| `UPSTREAM_CA_BUNDLE_FILE` | unset | PEM bundle that replaces the default trust store for upstreams and token endpoints, for upstreams behind a private CA. Hostname verification stays on. |
| `UPSTREAM_CIRCUIT_FAILURE_THRESHOLD` | `5` | Consecutive transport failures that open an upstream's circuit. |
| `UPSTREAM_CIRCUIT_RESET_SECONDS` | `30` | Time before a half-open trial call is allowed. |

## Compose-only variables

| Variable | Used by | Notes |
|---|---|---|
| `POSTGRES_PASSWORD` | `postgres`, `api` | Required. Keep it in `.env`, never commit it. |
| `UPSTREAM_ALLOWED_DESTINATIONS` | `api`, `egress-config` | The same value drives the gateway and the rendered Squid rules. |
| `ASG_IMAGE` | `api`, `migrate`, `egress-config` | Published image to run instead of building from source. |
| `ASG_DOMAIN` | `https` (`compose.tls.yaml`) | Public host name; Caddy obtains its certificate automatically. |
