# AI Agent Security Gateway

A tenant-aware, framework-independent security and governance gateway for
arbitrary AI agents. The gateway is designed to authenticate agent identities,
enforce per-tool and per-resource authorization, mediate approved MCP tools,
and persist security audit events.

## Current implementation status

- **Milestone 1 — Application foundation:** implemented and locally validated
  by the project owner (FastAPI foundation, configuration, structured request
  logging, bounded async PostgreSQL connectivity, health checks, Docker Compose,
  CI, and baseline tests).
- **Milestone 2 — Database architecture:** SQLAlchemy models and six Alembic
  migration revisions are implemented. Apply and validate the migrations
  against the local PostgreSQL container before treating this milestone as
  complete.
- Agent authentication, control-plane APIs, authorization evaluation, MCP
  mediation, and protected tool execution are later milestones and are not
  implemented merely by adding these database tables.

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
Three opt-in tests apply migrations and verify cross-tenant foreign-key rejection
and audit append-only triggers. Create a separate disposable database first:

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
