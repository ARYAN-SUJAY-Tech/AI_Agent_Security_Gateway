# ADR 0011: Upstream secrets and production connectivity

- Status: Accepted
- Date: 8 December 2026
- Work packages: WP8.1 (secret provider), WP8.2 (production connectivity)

## Context

Real upstream MCP servers need credentials: API keys, bearer tokens or OAuth
clients. Agents must never see them (I-6). The gateway must not become a
second secret store, and a secret-store outage must fail closed (I-9). Until
Milestone 8, any upstream with a credential reference was refused outright.

## Decision

### References, not secrets

- **Bindings.** `upstream_credentials` (migration 0010) stores a *reference*,
  `<provider>:<path>#<key>`, bound to one organization, one upstream and the
  **exact destination origin** of that upstream at bind time.
  - Bindings are immutable apart from revocation, which a trigger enforces.
  - There is at most one active binding per upstream.
  - Rotation creates a new binding that links to the one it replaced.
- **Tenant scope.** A reference path must sit under
  `<SECRET_PATH_PREFIX>/<organization_id>/`. A tenant cannot name another
  tenant's secret, even if the provider's own policy would allow the read.
- **Moving the endpoint revokes.** Changing an upstream's endpoint, or revoking
  the upstream, revokes its binding (`ENDPOINT_CHANGED`, `UPSTREAM_REVOKED`).
  If the destination still differs at injection time, the call is refused
  (`CREDENTIAL_DESTINATION_MISMATCH`). A credential is never sent anywhere
  except where it was bound.
- **Bind-time check.** A binding is checked before it is saved: the secret
  must resolve now, and an OAuth binding must obtain a token now.

### Providers

- **HashiCorp Vault KV v2** is the first production adapter. It is widely
  deployed in the target market, needs no new SDK dependency (it uses the HTTP
  API through `httpx`), and covers on-prem and every cloud.
  - Its token comes from `VAULT_TOKEN_FILE` (required in production). The
    file is re-read on every lookup, so tokens rotated by Vault Agent sinks
    apply at once.
  - `VAULT_NAMESPACE` and a private CA (`VAULT_CA_CERT_FILE`) are supported.
  - HTTPS is required outside loopback dev/test.
  - Redirects are refused, environment proxies are ignored, and responses are
    bounded.
- **Development** reads a local JSON file. It is refused at startup outside
  `local`/`test`.
- **`none`** is the default: credentialed upstreams fail closed.

Cloud KMS and secret-manager adapters (AWS, GCP, Azure) can be added behind
the same `SecretProvider` protocol when a customer needs them.

### Injection

- **Credential kinds:**
  - `bearer` sends `Authorization: Bearer <secret>`;
  - `header` sends `<name>: <secret>`. Hop-by-hop, cookie, MCP routing,
    forwarding and content headers are refused as names;
  - `oauth2_client_credentials`: the gateway requests a token from the
    upstream's authorization server (client credentials grant, `scope`, and
    the RFC 8707 `resource` indicator), using `client_secret_basic` or
    `client_secret_post`. Tokens are cached until 30 s before `expires_in`.
- **Token requests** go through the same destination allowlist, egress proxy,
  pinning and response bounds as tool calls. The token endpoint must be an
  approved destination.
- **When.** Credentials are resolved just before dispatch (and before
  discovery). Headers are added after the inbound-credential strip, and only
  on requests to the bound destination. Inbound agent credentials are never
  forwarded.

### Caching and revocation

- Secret values are cached per process for `SECRET_CACHE_TTL_SECONDS`
  (default 60 s, bounded by `SECRET_CACHE_MAX_ENTRIES`). OAuth tokens are
  cached until shortly before they expire.
- **Revoking a binding takes effect on the next request on every replica,**
  because the binding is read from PostgreSQL per call.
- **Changing a value inside Vault** takes effect within the cache TTL. Rebind
  or revoke to force it sooner; the replica handling that request drops its
  cache at once.

### Redaction

- Values are carried as `SecretStr`.
- `ResolvedCredential` has a redacting `repr`.
- Errors carry reason codes only, and no API ever returns a value.
- A canary-secret test scans logs at DEBUG level (JSON and raw record dicts),
  audit and credential rows, API responses and tool results. A deliberate
  logging mutation proves that this scan catches a leak.

### Production connectivity (WP8.2)

- **Network-level deny** of internal and metadata destinations, and a managed
  destination policy: the Squid egress proxy (ADR 0007) renders its rules
  from `UPSTREAM_ALLOWED_DESTINATIONS`.
- **TLS** verification is always on. `UPSTREAM_CA_BUNDLE_FILE` supplies a
  private CA for upstreams (direct and proxy modes) and for token endpoints.
- **Connection isolation:** every invocation builds its own client and pool,
  with no keep-alive. Connections are therefore never shared across
  organizations, upstreams or credentials. Pooling for throughput is M10
  work.
- **Circuit breaker** per upstream:
  - after `UPSTREAM_CIRCUIT_FAILURE_THRESHOLD` consecutive *transport* failures
    (unreachable, timeout, cut-off response), calls fail fast before dispatch
    with `UPSTREAM_CIRCUIT_OPEN`;
  - after `UPSTREAM_CIRCUIT_RESET_SECONDS`, one trial call is allowed;
  - tool errors and JSON-RPC errors never trip it;
  - it is per process.
- **Health:** `/health/ready` reports `secret_provider`. If the provider is
  down, it returns `degraded` with HTTP 200: only credentialed calls fail
  (closed), so the instance stays in rotation.
- **Graceful drain:** uvicorn's `--timeout-graceful-shutdown 30`, and Compose
  `stop_grace_period: 40s`.
- **Outages fail closed:**
  - a provider outage gives `SECRET_PROVIDER_UNAVAILABLE`, not dispatched;
  - an egress-proxy outage means the connection is refused, so the call is
    `failed` and never reaches the upstream.

## Consequences

- The existing `upstream_servers.credential_secret_ref` column is ignored, and
  any value in it still fails closed. Bind credentials through
  `PUT /upstream-servers/{id}/credential`.
- Secret references are visible to administrators (they are not secrets). The
  Vault policy should grant the gateway read access only to
  `<mount>/data/<prefix>/*`.
- Circuit-breaker state and caches are per process. Distributed state comes
  with M10.
