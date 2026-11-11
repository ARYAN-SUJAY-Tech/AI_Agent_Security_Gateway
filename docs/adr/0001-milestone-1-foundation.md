# ADR 0001: Milestone 1 application foundation

- Status: Accepted for Milestone 1
- Date: 2026-11-10

## Context

The Phase 1 specifications require a Python/FastAPI modular monolith, PostgreSQL, SQLAlchemy 2.x, Alembic, asynchronous network I/O where supported, bounded connection pools, structured logs with correlation IDs, and health checks that distinguish process liveness from required dependency readiness.

## Decisions

1. Use Python 3.12 and pin direct runtime/development dependencies in `pyproject.toml`.
2. Use FastAPI with an application factory and lifespan-managed resources.
3. Use SQLAlchemy's async engine and asyncpg with bounded pool settings and pre-ping.
4. Keep PostgreSQL as a required dependency; do not introduce Redis in this milestone.
5. Liveness does not probe dependencies. Readiness probes PostgreSQL and fails closed with a generic response.
6. Generate a gateway-controlled correlation UUID for every request. Treat caller request IDs as untrusted, length/character constrained metadata.
7. Emit structured JSON logs containing route path, method, status, duration, and correlation metadata only. Do not log headers, bodies, query strings, or exception messages.
8. Do not automatically run migrations during application startup.
9. Disable proxy-header trust by default. A deployment may enable trusted proxy handling only after configuring a specific trusted ingress boundary.

## Consequences

This milestone provides a reproducible application shell, not a usable secured gateway. No agent, administrator, MCP, authorization, or audit endpoints are implemented yet. Those are introduced in later milestones with their own ADRs and tests.
