# ADR 0005: Deterministic resource-scoped authorization engine

- Status: Accepted for Phase 1 implementation
- Milestone: 5

## Context

Milestone 4 established authenticated agent identity and tenant context. The
existing schema already contains permissions, organization-scoped roles,
role assignments, role permission effects, direct agent permission grants,
tool-operation permission requirements, policy versions, and append-only
audit events. The gateway now needs a framework-independent evaluator that
combines those records for each protected operation.

## Decisions

1. The evaluator in `app.authorization.engine` is pure Python and has no
   FastAPI, MCP, or SQLAlchemy dependency.
2. The database service derives permission codes exclusively from the
   organization-scoped `tool_permission_requirements` row. Agent input never
   chooses its own permission code.
3. Every authorization request must identify a resource by exact ID or a
   canonical namespace. Missing or malformed resource identity is denied.
4. Direct grants are always resource-scoped. An allowlist compares exact
   resource ID strings. An indeterminate or malformed deny scope causes a
   fail-closed denial rather than being treated as a non-match. A namespace is a slash-delimited hierarchy; a grant
   matches itself and descendants only at segment boundaries. Wildcards,
   empty segments, `.` and `..` segments, and backslashes are unsupported.
5. Role permission allows express action entitlement but do not independently
   authorize a resource. A matching scoped direct allow is still required.
   This prevents a broad role permission from becoming unrestricted resource
   access. Role denies are decisive.
6. Expired assignments and grants are ignored. Any matching active deny
   overrides every allow.
7. The Phase 1 policy DSL is intentionally narrow:

   ```json
   {
     "match": {
       "permission_code": "records.read",
       "resource_type": "customer_record",
       "resource_id": "customer-record-1001"
     }
   }
   ```

   `match` must be a non-empty object containing only exact-equality
   conditions from `permission_code`, `resource_type`, `resource_id`, and
   `resource_namespace`. A matching `deny` policy denies. A policy with an
   unsupported or malformed definition causes a fail-closed denial. An
   `allow` policy does not create a permission and cannot bypass the required
   scoped grant. Policy priority is deterministic ordering metadata; it never
   weakens deny precedence.
8. Authorization decisions append a minimized `authorization.decision`
   audit event and commit the dedicated authorization transaction before
   returning, so the audit record is durable before protected upstream
   execution. If commit fails, the service rolls back and raises
   `AuthorizationAuditError`; execution must not proceed.
9. No authorization-result cache is introduced. Current assignments, grants,
   and active policies are read for every decision to preserve immediate
   revocation semantics.

## Consequences

- Role permissions and scoped grants have deliberately separate purposes.
  Administrators must create a scoped grant for each resource or namespace
  access path in Phase 1.
- The policy DSL is limited and auditable. Rich ABAC expressions, arbitrary
  predicates, wildcard precedence, and user-defined code are deferred.
- The current service authorizes a configured tool operation but does not
  execute it. The later MCP orchestration layer must validate tool arguments,
  derive canonical resource identity from trusted mappings, use a dedicated
  authorization session, and only invoke the upstream after this service
  returns an audited allow decision.
- A future API for role/grant/policy administration must enforce admin roles,
  audit mutations, and prevent agents from changing their own authorization.

## Security invariants

- Default deny.
- Explicit deny overrides allow.
- Organization context comes from the authenticated principal.
- Tool permission requirements are gateway-controlled.
- Resource scope is mandatory.
- Unsupported scope or policy semantics fail closed.
- Authorization audit must be committed before protected execution.
