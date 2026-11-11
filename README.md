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
- **Milestone 4 — Authentication and tenant isolation:** implemented with a
  request-scoped agent authentication dependency, verified tenant context,
  and tenant-scoped repository primitives. Run the full local and PostgreSQL
  integration test instructions below before merging this milestone.
- **Not yet implemented:** permission evaluation, tool/upstream governance,
  MCP mediation, and protected tool execution. Authentication does not imply
  authorization, and this milestone does not expose an MCP execution route.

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

2. Build and start PostgreSQL and the API:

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

5. Check service health:

   ```bash
   curl -i http://127.0.0.1:8000/health/live
   curl -i http://127.0.0.1:8000/health/ready
   ```

6. Open the API documentation at `http://127.0.0.1:8000/docs`.

Stop services with `docker compose down`. Add `-v` only when you intentionally
want to delete the local PostgreSQL volume.

## Local Python development

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e '.[dev]'
```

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
- The six initial revisions are `0001_core_tenants`, `0002_agent_identity`,
  `0003_authorization`, `0004_tool_registry`, `0005_policies`, and `0006_audit`.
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
Seven opt-in tests apply migrations and verify cross-tenant foreign-key rejection,
audit append-only triggers, credential authentication/revocation, credential
overlap enforcement, and tenant-scoped repository isolation. Create a separate
disposable database first:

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
The integration tests apply Alembic migrations and insert test records. The
three tests are skipped when the variable is not set.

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
