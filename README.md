# AI Agent Security Gateway

A tenant-aware, framework-independent security and governance gateway for
arbitrary AI agents. The gateway is designed to authenticate agent identities,
enforce per-tool and per-resource authorization, mediate approved MCP tools,
and persist security audit events.

## Current implementation status

- **Milestone 1 — Application foundation:** implemented; local health checks,
  Docker Compose startup, and baseline tests were validated.
- **Milestone 2 — Database architecture:** implemented with SQLAlchemy models
  and seven Alembic revisions, including credential rotation.
- **Milestone 3 — Identity and credentials:** implemented with administrator
  OIDC validation, tenant membership resolution, agent lifecycle APIs, and
  one-time opaque agent credentials.
- **Milestone 4 — Authentication and tenant isolation:** implemented with
  request-scoped agent authentication, verified tenant context, and
  tenant-scoped repository primitives.
- **Milestone 5 — Authorization engine:** implemented and pushed; includes
  framework-independent authorization evaluation, resource-scoped grants,
  deny-overrides behavior, default-deny handling, and authorization auditing.
- **Milestone 6 — MCP data plane and hardening:** authenticated `/mcp`
  endpoint with governed invocation. The hardening work packages are
  implemented:
  - bounded upstream responses;
  - exact-destination egress with pinned connections and a Squid egress proxy;
  - `success`/`failure`/`unknown` outcome semantics with a reconciler;
  - deny-aware discovery with signed cursors;
  - explicit active tool versions.

  It is verified by real-client interoperability tests in both MCP protocol
  eras against PostgreSQL. Release evidence and remaining limitations:
  [`docs/m6-review.md`](docs/m6-review.md) and the
  [operator runbook](docs/operations/runbook.md).

Authentication does not imply authorization. Protected tool execution must
pass tenant resolution, argument validation, authorization, and mandatory
audit persistence before an upstream MCP request is made.

- **Milestone 7 — Control plane and tool governance:** onboarding works
  through the admin API only.
  - Upstream server registry with optimistic concurrency, plus discovery that
    records untrusted proposals pinned by digest.
  - Review flags for suspicious descriptions and look-alike names.
  - Digest-bound approval with separation of duties for high-risk tools.
  - A version lifecycle enforced by a database trigger: proposed → approved →
    active → deprecated/quarantined → revoked.
  - Drift quarantine, on demand and scheduled.
  - JSON-Pointer resource extraction, dry-run and grant APIs.

  See [`docs/control-plane.md`](docs/control-plane.md) and
  [ADR 0010](docs/adr/0010-control-plane-and-tool-definition-integrity.md).
  To try it by hand, use [`dev/README.md`](dev/README.md): a local OIDC
  issuer, a mock upstream and a guided walkthrough (development only).

- **Milestone 8 — Upstream secrets and production connectivity:**
  - Upstreams authenticate with gateway-managed credentials (bearer, API-key
    header, or OAuth 2.0 client credentials). The gateway stores only Vault
    references, scoped to the tenant and bound to the exact destination.
  - Agents never see these credentials, and no log, audit row or API
    response contains them; a canary test enforces this.
  - Private-CA support, a per-upstream circuit breaker, and secret-provider
    health in readiness.
  - Graceful drain on shutdown, and fail-closed behaviour on outages.

  See [ADR 0011](docs/adr/0011-upstream-secrets-and-production-connectivity.md).

- **Release 0.8 — production usability:**
  - Team management API, with anti-escalation rules and last-owner
    protection.
  - Audit search and NDJSON export for SIEMs.
  - A self-bootstrapping evaluation Vault (`compose.vault.yaml`).
  - A hardened Helm chart with NetworkPolicy-enforced egress.
  - A signed multi-arch release image with SBOM and provenance.

  **Start here: [docs/getting-started.md](docs/getting-started.md)**
  ([Kubernetes](docs/deploy-kubernetes.md)).

- **Release 0.9 — admin console:** a web console at `/admin`, served by the
  gateway itself.
  - Covers onboarding, digest-bound approval, agents and grants, the audit
    trail with export, and the team.
  - Sign-in with your identity provider (Authorization Code + PKCE, no client
    secret), under a strict Content Security Policy.
  - Every action is authorized again by the API.

  Setup: [docs/admin-ui.md](docs/admin-ui.md); design:
  [ADR 0012](docs/adr/0012-admin-web-ui.md).

## Requirements

- Python 3.12
- Docker Engine and Docker Compose plugin (recommended)
- PostgreSQL 17 for non-containerized development

## Quick start with Docker Compose

1. Create a local environment file:

   ```bash
   cp .env.example .env
   ```

   Replace the placeholder `POSTGRES_PASSWORD` in `.env` with a generated
   local password. Do not commit `.env`.

2. Build and start PostgreSQL, the egress proxy and the API. The `api`
   container runs on an internal-only network: its only route to upstream MCP
   servers is the `egress-proxy` (Squid), and `edge-*` forwarders publish the
   API and PostgreSQL on `127.0.0.1` (ADR 0007):

   ```bash
   docker compose up --build -d
   docker compose ps
   ```

3. Apply the reviewed database migrations explicitly:

   ```bash
   docker compose exec api alembic upgrade head
   ```

4. Verify the database revision:

   ```bash
   docker compose exec api alembic current
   ```

5. Verify that egress is enforced (every line must read `PASS`):

   ```bash
   docker compose exec -T api python - < deploy/egress/verify_egress.py
   ```

6. Check service health:

   ```bash
   curl -i http://127.0.0.1:8000/health/live
   curl -i http://127.0.0.1:8000/health/ready
   ```

7. Open the API documentation at `http://127.0.0.1:8000/docs`.

Stop services with `docker compose down`. Add `-v` only when you intentionally
want to delete the local PostgreSQL volume.

## Local Python development

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install --constraint constraints.txt -e '.[dev]'
```

`constraints.txt` locks every transitive dependency; CI and the Docker image
install with it, and `python scripts/check_dependency_lock.py` checks that it
matches `pyproject.toml`.

Run tests and quality checks:

```bash
PYTHONPATH=backend pytest -v
ruff check backend
ruff format --check backend
mypy backend/app
```

Generate offline PostgreSQL migration SQL for review:

```bash
PYTHONPATH=backend python -m alembic upgrade head --sql
```

## Database migration policy

- Alembic is the only supported schema-change mechanism.
- The application does not call `Base.metadata.create_all()` and does not
  automatically migrate the database during startup.
- Migrations must be reviewed and applied explicitly.
- The initial schema revisions are `0001_core_tenants`,
  `0002_agent_identity`, `0003_authorization`, `0004_tool_registry`,
  `0005_policies`, and `0006_audit`; `0007_credential_rotation` adds bounded
  credential overlap, and `0008_invocation_outcomes` adds the `unknown`
  invocation outcome and explicit active tool versions (with a backfill). See
  [`docs/migrations.md`](docs/migrations.md).
- Production must use separate migration-owner and runtime database roles.
  The local Compose role is for development only. The runtime role must not own
  the schema and must not have UPDATE, DELETE, or TRUNCATE privileges on
  `audit_events`.

## Security design notes

- Tenant-owned entities use organization identifiers and composite foreign
  keys to prevent cross-tenant references at the database layer.
- Agent credentials store verifiers or public-key/external-subject metadata,
  not reusable opaque plaintext secrets. Upstream credentials are represented
  by secret-manager references.
- Resource scopes currently admit only `allowlist` and wildcard-free
  `namespace` representations. Scope interpretation and canonical resource
  matching belong to the authorization layer; unsupported modes must deny.
- Tool versions are immutable snapshots. Policy definition fields are
  immutable; policy activation metadata may transition between lifecycle
  states.
- Audit events are protected by database triggers against UPDATE, DELETE,
  and TRUNCATE. Production role separation remains required for least privilege.
- `stdio` upstream records are constrained to disabled status in this Phase 1
  schema. Phase 1 remote upstream integration targets Streamable HTTP.
- The `tool.invoke` permission is seeded as a baseline canonical permission;
  additional permission codes require controlled provisioning.
- PostgreSQL RLS is not enabled in this milestone. Composite constraints and
  tenant-aware repository patterns are the baseline; RLS is a separate
  defence-in-depth decision.

## Documentation

See [`docs/README.md`](docs/README.md) for the architecture, requirements,
security, database, API, MCP, and test specifications. Accepted design
rationales are recorded in `docs/adr/`.

### PostgreSQL integration tests (dedicated test database only)

The default test suite intentionally does not connect to or mutate a database.
PostgreSQL integration tests are opt-in: they apply Alembic migrations and verify
database constraints, audit immutability, credential lifecycle behavior, and
tenant-scoped repository isolation. The number of integration tests may grow
between milestones. Create a separate disposable database first:

```bash
docker compose exec postgres createdb -U asg asg_test
```

Then, from the host with the project virtual environment activated, provide the
same local password configured in `.env`:

```bash
ASG_TEST_DATABASE_URL='postgresql+asyncpg://asg:<password>@127.0.0.1:5432/asg_test' \
  PYTHONPATH=backend pytest backend/tests/test_postgres_integration.py -v
```

Do not point `ASG_TEST_DATABASE_URL` at a database containing application data.
The integration tests apply Alembic migrations and insert test records. Tests
requiring PostgreSQL are skipped when the variable is not set; a successful
default test run does not replace running this dedicated integration suite.

## Milestone 3: identity and credentials

Milestone 3 adds administrator OIDC validation, tenant membership resolution,
agent registration and lifecycle APIs, and one-time opaque agent credentials.
The administrator control plane fails closed with
`ADMIN_IDENTITY_PROVIDER_NOT_CONFIGURED` until `ADMIN_OIDC_ISSUER`,
`ADMIN_OIDC_AUDIENCE`, and `ADMIN_OIDC_JWKS_URL` are configured. Only RS256 is
accepted by this initial profile. Configure these values from a trusted
identity-provider configuration; never accept issuer or JWKS URLs from API
requests.

The first organization owner is provisioned out-of-band after the OIDC
provider is configured. From the repository root, with `PYTHONPATH=backend`
and a valid `DATABASE_URL` in the environment, run:

```bash
python -m app.cli.bootstrap_organization \
  --name "Example Organization" \
  --slug example-organization \
  --issuer "https://identity.example.com/" \
  --subject "the-exact-oidc-sub-claim" \
  --email "owner@example.com"
```

The `--issuer` value must exactly match the token `iss` claim and the
`--subject` value must exactly match the token `sub` claim. The command creates
an organization and an owner membership; it does not create or authenticate an
identity-provider account.

Agent credentials are returned once as
`asg_live_<credential-uuid>.<random-secret>`. Store the complete value in a
secret manager. Only SHA-256 verifiers and a token fingerprint are stored in
PostgreSQL. Because these secrets are generated from 256 bits of CSPRNG
entropy, this verifier is not intended for human passwords. Authentication
checks credential, agent, and organization status against PostgreSQL on every
request. Rotate credentials with a bounded overlap; the old credential is
rejected at its `revokes_at` deadline.

### Control-plane routes

- `GET /api/v1/me`
- `GET /api/v1/organizations`
- `GET /api/v1/organizations/{organization_id}`
- `POST /api/v1/agents`
- `GET /api/v1/agents`
- `GET /api/v1/agents/{agent_id}`
- `PATCH /api/v1/agents/{agent_id}`
- `POST /api/v1/agents/{agent_id}/activate`
- `POST /api/v1/agents/{agent_id}/disable`
- `POST /api/v1/agents/{agent_id}/revoke`
- `GET /api/v1/agents/{agent_id}/credentials`
- `POST /api/v1/agents/{agent_id}/credentials`
- `POST /api/v1/agents/{agent_id}/credentials/{credential_id}/rotate`
- `POST /api/v1/agents/{agent_id}/credentials/{credential_id}/revoke`

Tenant-scoped routes require `X-Organization-ID`; the value is only a
selector and is checked against the authenticated administrator's active
membership. The first credential issuance/rotation response is marked
`Cache-Control: no-store, private` and must not be logged or retained in
application telemetry.

Apply the new migration before using the new credential lifecycle:

```bash
docker compose exec api alembic upgrade head
```

The new migration is `0007_credential_rotation`, which adds a bounded
credential-overlap deadline. OIDC settings may remain unset during local
health-check development, but all administrator control-plane operations
will remain unavailable until a trusted provider is configured.


## Milestone 4: authentication and tenant isolation

Milestone 4 adds request-scoped agent authentication, a typed tenant context
derived from verified principals, and tenant-scoped repository primitives
for tenant-owned records. The agent dependency is intentionally attached to
protected routes rather than installed as global middleware: it performs a
live database credential/status check and should not affect health or human
administrator routes. Agent authentication remains separate from tool
authorization; no tool execution route is enabled by this milestone.

## Authorization engine (Milestone 5)

The framework-independent authorization evaluator lives in
`backend/app/authorization/engine.py`; the SQLAlchemy orchestration service is
in `backend/app/authorization/service.py`. Each tool operation is mapped to a
permission through the tenant-owned `tool_permission_requirements` table.
Agents cannot supply permission codes. Authorization requires a matching
resource-scoped direct grant; role permissions provide action entitlement but
never turn into unrestricted resource access. Explicit deny wins, expired
assignments/grants are ignored, and unsupported active policy definitions
fail closed.

The Phase 1 policy definition is intentionally narrow and is documented in
[ADR 0005](docs/adr/0005-authorization-engine.md). The service commits an
append-only authorization audit event in a dedicated transaction before
returning. The invocation orchestrator must use a dedicated session and only
execute after an audited allow decision; audit persistence failure prevents
execution.

Run the pure authorization tests with:

```bash
PYTHONPATH=backend pytest -v backend/tests/test_authorization_engine.py
```

## MCP data plane (Milestone 6)

The gateway exposes an authenticated MCP Streamable HTTP endpoint at `/mcp`.
The endpoint uses the official MCP Python SDK pinned in `pyproject.toml`; install
updated dependencies after pulling this milestone:

```bash
pip install -e '.[dev]'
```

The MCP endpoint requires the existing gateway-issued agent bearer credential
on every HTTP exchange. The authenticated tenant is derived from the credential
and database records, never from MCP arguments. Only active tools with a
potential direct allow grant are advertised; every `tools/call` repeats the
full Milestone 5 authorization check and commits its authorization audit record
before any upstream request.

### Tool authorization configuration

Each approved tool has an explicit active version (`tools.active_version_id`).
Discovery and execution use only that version's schemas and its
gateway-controlled `configuration.authorization` object:

```json
{
  "authorization": {
    "operation": "invoice.read",
    "resource_id_argument": "invoice_id"
  }
}
```

How it is applied:
- The `operation` resolves against `tool_permission_requirements`.
- The resource argument must be a non-empty top-level string. Resource IDs are
  normalized to Unicode NFC and trimmed.
- The gateway does not accept permission codes, operation names, tenant IDs,
  upstream URLs, upstream tool names or credential references from the caller.

Changing what executes means activating another version with
`app.services.tool_versions.activate_tool_version`, which is audited (ADR 0009).

### Invocation outcomes

Each call is recorded as append-only audit events sharing one correlation ID,
which is returned in `_meta["io.asg/correlationId"]` on every result:

1. `authorization.decision`, committed before anything else;
2. `tool.dispatch`, committed before the upstream request;
3. `tool.execution`, with outcome `success`, `failure` or `unknown`.

`unknown` means the upstream may have acted, for example after a timeout or a
cut-off response. Agents are told not to retry automatically. A background
reconciler closes dispatches that never received a terminal event (ADR 0008).

### Upstream egress configuration

Outbound MCP connections are disabled by default. Approve exact origins:

```dotenv
UPSTREAM_ALLOWED_DESTINATIONS=["https://mcp.vendor.example"]
UPSTREAM_EGRESS_PROXY_URL=http://egress-proxy:3128
```

Rules:
- HTTPS defaults to port 443; any other port must be listed explicitly.
- Plain HTTP and `UPSTREAM_ALLOW_PRIVATE_NETWORKS` are development-only and
  refused at startup outside `local`/`test`.
- Production requires the egress proxy and `MCP_CURSOR_SECRET`.
- In direct mode the gateway connects only to the DNS answers it validated.
- In proxy mode the proxy resolves and enforces the same rules.
- Responses are size-bounded while streaming; compressed bodies and redirects
  are refused.

The full list of settings is in [`docs/configuration.md`](docs/configuration.md).

For production MCP ingress, configure exact SDK transport host/origin patterns:

```dotenv
MCP_ALLOWED_HOSTS=["gateway.example.com:443"]
MCP_ALLOWED_ORIGINS=["https://console.example.com"]
```

Both lists are required in production. Use the actual externally visible host
and browser origins. Do not use wildcard origins in production.

Upstream credential references fail closed until the Milestone 8
secret-provider adapter exists. The inbound agent bearer token is never
forwarded upstream. Discovered upstream tools are proposals only and are not
automatically inserted into or enabled in the approved registry.

### Milestone 6 validation and known limitations

The release gate (spec section 8) is recorded with commands and results in
[`docs/m6-review.md`](docs/m6-review.md). To reproduce it locally:

```bash
python scripts/check_dependency_lock.py
ruff check backend && ruff format --check backend && mypy backend/app
ASG_TEST_DATABASE_URL='postgresql+asyncpg://asg:<password>@127.0.0.1:5432/asg_test' \
  PYTHONPATH=backend pytest -ra
```

`backend/tests/test_mcp_interoperability.py` drives the real MCP SDK client
through the running gateway to a controlled upstream, in both
`server/discover` (2026-07-28) and legacy `initialize` modes. It needs
`ASG_TEST_DATABASE_URL`.

The remaining limitations are listed in the
[operator runbook](docs/operations/runbook.md#7-known-limitations-milestone-6).
The main ones:
- no upstream secret provider (M8);
- no admin API for tool onboarding and approval (M7);
- per-process concurrency limits only (M10);
- single top-level resource IDs (M9);
- no tamper evidence for audit rows beyond database controls (M10).
