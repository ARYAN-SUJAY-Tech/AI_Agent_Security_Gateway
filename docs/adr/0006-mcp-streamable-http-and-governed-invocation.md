# ADR 0006: MCP Streamable HTTP and governed tool invocation

- Status: Accepted; amended by ADR 0007, ADR 0008 and ADR 0009 (Milestone 6 hardening, 28 November 2026)
- Date: 11 November 2026

## Context

The gateway must act as an MCP server for agent hosts and as an MCP client for approved remote upstream servers. Tool definitions are tenant-scoped and stored in PostgreSQL; they cannot be statically registered at process startup. Every invocation must be independently authenticated, schema-validated, resource-resolved, authorized, audited before execution, and routed only to its registered upstream mapping.

## Decisions

1. Use the official Model Context Protocol Python SDK, pinned to `mcp==2.3.0`, and the Streamable HTTP transport. The low-level `Server` API is selected because the tool catalogue is tenant-dynamic and its schemas come from approved database records.
2. Mount the SDK's Streamable HTTP ASGI application at `/mcp` inside FastAPI. Use stateless HTTP and JSON responses for this first data-plane release. No caller-supplied MCP session ID is treated as identity.
3. Authenticate every HTTP exchange on `/mcp` with the existing gateway-issued opaque agent credential. The authentication middleware revalidates credential, agent, and organization status against PostgreSQL on each exchange. The verified `AgentPrincipal` is propagated through a request-scoped `ContextVar`; no agent or organization identity is accepted from MCP arguments.
4. Use JSON Schema Draft 2020-12 validation through `jsonschema==4.26.0`. Tool schemas must be object schemas, bounded in size and depth, and may use local references only. Arguments are bounded in size and depth before validation.
5. Tool operation and resource argument mappings are gateway-owned `authorization` values in the configuration of the tool's explicit active version (`tools.active_version_id`, ADR 0009). The minimum accepted shape is:

   ```json
   {
     "authorization": {
       "operation": "invoice.read",
       "resource_id_argument": "invoice_id"
     }
   }
   ```

   The permission code and resource type are still resolved from `tool_permission_requirements`; they are never accepted from the caller. This release supports a top-level string resource-ID argument only. Missing/ambiguous extraction denies.
6. `tools/list` returns active tenant tools for which some invocation could be allowed under the same grants, denies, expiry and policies used by `tools/call` (amended by ADR 0009: deny-aware, stable order, tenant-bound cursors, `ttlMs=0`, `cacheScope=private`). Listing is a usability filter only; `tools/call` repeats the full authorization service and audit checks.
7. Authorization is performed using the existing Milestone 5 service. Its authorization-decision audit commit must succeed before any upstream call begins. A `tool.dispatch` event is committed before the upstream request and a terminal `tool.execution` event (`success`, `failure` or `unknown`) afterwards (amended by ADR 0008).
8. Upstream endpoints require an exact `(scheme, host, port)` allowlist (`UPSTREAM_ALLOWED_DESTINATIONS`). HTTPS is required outside local/test environments. In direct mode, DNS answers are validated and the connection is pinned to them; in proxy mode, the Squid egress proxy resolves and enforces the same rules, and production requires proxy mode (amended by ADR 0007).
9. The caller cannot provide endpoint URLs, upstream tool names, credentials, permission codes, operation names, or resource extraction rules. Upstream credential references are not resolved in this release: if a configured upstream has a credential reference, execution fails closed until a gateway-managed secret-provider adapter is configured. The inbound agent bearer token is never forwarded.
10. Calls are bounded by a total per-tool deadline, a gateway-wide concurrency semaphore whose wait is bounded by that deadline, request size limits, streaming response size and header limits on decoded bytes, and sanitized error results. Automatic retries are not performed, including the SDK's `input_required` loop (amended by ADR 0008).
11. Discovered upstream tools are proposals only. The discovery helper does not persist, approve, or activate them.

## Consequences and explicit limitations

- The existing opaque credential profile remains in place; this ADR does not claim OAuth 2.0 interoperability.
- Upstream credential-provider integration and administrator-facing upstream/tool registration/approval APIs remain follow-on work. Configured secret references fail closed.
- Resource extraction supports top-level string identifiers only. Ownership resolution for resource identifiers must be implemented by a trusted resolver or enforced by the upstream tool/data source; caller-supplied ownership attributes are not trusted.
- Host allowlisting and DNS checks are defense in depth, not a replacement for production egress firewalling or a controlled egress proxy.
- Tool discovery filtering is not authorization. Every call is independently evaluated.
- MCP resources, prompts, sampling, elicitation, stdio upstreams, and arbitrary command execution are not exposed.

## Verification status (Milestone 6 release gate)

The verification requirements below are covered by
`backend/tests/test_mcp_interoperability.py` (real SDK client, gateway, controlled
upstream and PostgreSQL, in both 2026-07-28 and legacy `initialize` modes),
`backend/tests/test_m6_review_findings.py` and
`backend/tests/test_mcp_hardening_units.py`. Evidence is recorded in
`docs/m6-review.md`.

## Verification requirements

The release gate includes protocol initialize/list/call interoperability, missing/invalid credential rejection, tenant-bound tool resolution, strict input schema validation, default-deny authorization, explicit-deny precedence, audit-before-execution, upstream timeout/response limits, safe output handling, and sanitized failures. Integration tests must use a real PostgreSQL test database and a controlled local MCP upstream fixture.
