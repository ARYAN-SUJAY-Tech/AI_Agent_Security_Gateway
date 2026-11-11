# AI Agent Security Gateway — Milestone 1

Milestone 1 establishes the repository, application configuration, structured request logging, PostgreSQL connectivity, health checks, local Docker environment, and automated tests. It does **not** yet implement agent authentication, authorization, MCP mediation, tool execution, or audit persistence.

## Requirements

- Python 3.12
- Docker Engine and Docker Compose plugin (recommended)
- PostgreSQL 17 for non-containerized development

## Quick start (Docker Compose)

1. Copy the environment template:

   ```bash
   cp .env.example .env
   ```

2. For local-only development, the compose file supplies a clearly marked development password. Before sharing the environment or deploying it, set a strong `POSTGRES_PASSWORD` in your shell or deployment secret store. Do not commit `.env`.

3. Start the services:

   ```bash
   docker compose up --build -d
   docker compose ps
   ```

4. Check health:

   ```bash
   curl -i http://127.0.0.1:8000/health/live
   curl -i http://127.0.0.1:8000/health/ready
   ```

5. Open the generated OpenAPI document at `http://127.0.0.1:8000/docs`.

Stop services with `docker compose down`. Add `-v` only when you intentionally want to delete the local PostgreSQL volume.

## Local Python development

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e '.[dev]'
cp .env.example .env
```

Start PostgreSQL separately, then run:

```bash
set -a && source .env && set +a
PYTHONPATH=backend uvicorn app.main:app --reload
```

Run checks:

```bash
PYTHONPATH=backend pytest
ruff check backend
ruff format --check backend
mypy backend/app
```

## Health semantics

- `GET /health/live`: process liveness only; it does not depend on PostgreSQL.
- `GET /health/ready`: checks the required PostgreSQL dependency and returns `503` when it cannot be reached. It does not expose connection details or exception text.

## Request correlation

Every HTTP request receives a gateway-generated UUID correlation ID in `X-Correlation-ID`. A caller-provided `X-Request-ID` is treated as untrusted metadata: it is accepted only when it matches a conservative character/length allowlist; otherwise a new opaque request ID is generated. Logs contain method, route path, status, duration, and correlation metadata only. Authorization headers, cookies, request bodies, query strings, and database URLs are not logged.

## Database migrations

Alembic is configured and ready for the next milestone. No application tables are created in this milestone, and the application deliberately does not run migrations automatically at startup. Once models are introduced, apply reviewed migrations explicitly with:

```bash
PYTHONPATH=backend alembic upgrade head
```

## Security and deployment notes

- The compose configuration is for local development, not a production deployment profile.
- Replace all development credentials and use a managed secret store for deployed environments.
- Terminate TLS at a trusted ingress in production. Do not expose PostgreSQL publicly.
- The application does not trust forwarded headers from arbitrary proxies. The container command disables Uvicorn's proxy-header trust; configure a trusted proxy boundary explicitly before enabling it.
- The API currently has no public administrative or agent operations. Health endpoints are the only routes implemented.
- Dependency versions are pinned in `pyproject.toml`; run vulnerability scanning and update pins through review before release.

## Milestone boundary

Included: repository foundation, settings, bounded async database engine, request correlation, structured logs, liveness/readiness, Docker Compose, Alembic bootstrap, CI, and tests.

Deferred: schema/models and initial migration, organization/agent identity, credential issuance and verification, admin OIDC, authorization, tool/upstream registry, MCP SDK integration, audit persistence, and production secret/egress infrastructure.
