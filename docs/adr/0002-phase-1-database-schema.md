# ADR 0002: Phase 1 relational schema and migration strategy

- Status: Accepted for Milestone 2
- Date: 2026-11-11

## Context

The Phase 1 database contract defines a tenant-aware PostgreSQL schema for
arbitrary agent identities, human administrator membership, credentials,
RBAC, resource-scoped grants, approved upstream MCP servers, governed tools,
versioned policies, and append-only audit events.

## Decisions

1. Use SQLAlchemy 2.x typed declarative mappings and PostgreSQL UUID,
   TIMESTAMPTZ, and JSONB storage.
2. Use six ordered Alembic revisions: core tenants, agent identity,
   authorization, tool registry, policies, and audit.
3. Enforce tenant consistency with composite foreign keys in addition to
   tenant-scoped application queries.
4. Store only credential verifiers, public-key material, external subject
   identifiers, and secret-manager references; never store reusable opaque
   credential plaintext or upstream private credentials.
5. Support only `allowlist` and wildcard-free `namespace` resource-scope
   modes at the schema boundary. Unsupported modes are rejected.
6. Treat tool versions as immutable snapshots. Policy definition fields are
   immutable while activation metadata can transition; edits create a new
   policy version. A partial unique index allows at most one active version
   per organization and policy name.
7. Enforce audit append-only behavior with PostgreSQL triggers and revoke
   mutation privileges from PUBLIC. Production deployments must additionally
   use a dedicated runtime database role that is not the schema owner; the
   migration role and runtime role must be separate.
8. Seed only the baseline `tool.invoke` permission. Additional canonical
   permissions are provisioned through a controlled, versioned process.
9. Do not create `tool_invocations` in Phase 1; `audit_events` remains the
   security event source of truth until a separate operational requirement
   justifies another table.
10. Do not enable PostgreSQL RLS in this milestone. Composite foreign keys
    and mandatory tenant-aware repositories are the baseline; RLS remains
    a separately reviewed defence-in-depth decision.

## Consequences

- Migrations must be applied explicitly with Alembic; application startup
  must not create tables automatically.
- The local Compose database uses a single development role for ease of
  setup. This is not the production privilege model. Production must
  provision separate migration and runtime roles and grant the runtime role
  only the required DML privileges, including INSERT/SELECT but not
  UPDATE/DELETE/TRUNCATE on `audit_events`.
- Database migrations are PostgreSQL-specific and are validated using the
  PostgreSQL dialect. Cross-tenant integrity must be tested against a real
  PostgreSQL instance.
