# ADR 0004: Request authentication and tenant-scoped repositories

- Status: Accepted for Milestone 4 implementation
- Date: 2026-11-11

## Context

Milestone 3 established administrator OIDC identity mapping, gateway-issued
opaque agent credentials, live credential/agent/organization status checks,
and the principal data structures. Phase 1 requires each protected request
to resolve a verified principal and derive tenant context from trusted
server-side records. Tenant-owned reads and writes must not rely on caller
supplied organization or agent identifiers.

## Decisions

1. Agent authentication is a database-backed FastAPI dependency, not a
global ASGI middleware. This allows only explicitly protected data-plane
routes to require agent authentication and uses FastAPI's request-scoped
SQLAlchemy session lifecycle. The dependency authenticates the bearer
credential against the credential, agent, and organization records.
2. The opaque credential profile from ADR 0003 remains the implemented
local machine-authentication profile. It is not represented as OAuth access
token issuance. A standards-based OAuth/MCP authorization profile remains a
separate decision before MCP transport integration.
3. `AgentPrincipal` and `AdminPrincipal` are the only application-level
sources of organization context. Agent tenant identity is resolved from the
credential join. Administrator `X-Organization-ID` remains a selector only
and is accepted only after active membership and organization validation.
4. The request receives a typed `TenantContext` in request state after
principal verification. Request body, URL, `X-Agent-ID`, and agent-provided
`X-Organization-ID` values never establish an agent tenant.
5. `TenantScopedRepository` requires a verified admin or agent principal and
a tenant-owned SQLAlchemy model. Every `get`, `first`, and `list` query
includes `organization_id = principal.organization_id`. Inserts reject
entities whose organization does not match the principal.
6. Missing or invalid agent bearer credentials return a generic 401 response
with a Bearer challenge. Credential, agent, or organization existence is
not disclosed to unauthenticated callers.
7. Authentication remains distinct from authorization. This milestone does
not grant tool permissions or expose an MCP execution route; every future
protected tool invocation must separately invoke the authorization engine.

## Consequences

- New tenant-owned persistence code should use `TenantScopedRepository`
  rather than querying tenant-owned models by ID alone.
- Authentication dependencies must be attached explicitly to protected
  routes. Health routes remain unauthenticated and administrator routes
  continue to use the separate OIDC dependency.
- PostgreSQL integration tests verify that tenant A cannot retrieve tenant
  B's agent through the repository and cannot insert a tenant B entity.
