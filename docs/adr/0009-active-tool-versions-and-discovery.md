# ADR 0009: Explicit active tool versions and deny-aware discovery

- Status: Accepted
- Date: 28 November 2026
- Work package: WP6.5 (findings M6-F10, F18, F19, F20, F21, F22)

## Context

Several problems were found in how tool versions and discovery worked:

- Execution used the version with the highest `version_number`, and mixed in
  the tool row's configuration when a version lacked an `authorization`
  block.
- `tools/list` advertised the tool row's schema, while `tools/call` enforced
  the version's schema.
- Discovery showed a tool when *any* allow grant existed, ignoring explicit
  denies, role denies and policies.
- The list had no stable order and no cursor.
- Schemas had no bound on composition or `$ref` fan-out. A 1.4 KB schema took
  seconds of event-loop CPU per validation.

## Decision

1. **One explicit active version.** `tools.active_version_id` points to the
   version that executes.
   - Migration `0008` adds a composite foreign key
     `(active_version_id, id, organization_id) → tool_versions(id, tool_id,
     organization_id)`, so the pointer can only reference a version of the
     same tool in the same tenant.
   - `CHECK (status <> 'active' OR active_version_id IS NOT NULL)` prevents
     an active tool without a version.
   - A pointer column cannot hold two values, so "two active versions"
     cannot be represented.
   - Published versions remain immutable (trigger from `0004`).
   - Existing tools are backfilled: the latest version becomes active, and
     tools without versions get a version 1 snapshot of their row.
2. **One source of truth.** Both `tools/list` and `tools/call` use only the
   active version's input schema, output schema and configuration.
3. **Rollback.** `app.services.tool_versions.activate_tool_version` re-points
   the active version and appends a `tool.version.activated` audit event in
   the same transaction. The event records the reason code
   (`TOOL_VERSION_ACTIVATED` or `TOOL_VERSION_ROLLBACK`), the previous and new
   versions, the administrator and their reason. The admin API arrives in
   Milestone 7.
4. **Deny-aware discovery.** `discoverable_tool_ids` uses the same
   evaluator, grants, role effects, expiry and policies as `tools/call`. A
   tool is listed only if at least one allowlisted resource ID evaluates to
   *allowed*, meaning some invocation could succeed. `tools/call` remains
   authoritative.
5. **Pagination and caching.**
   - Tools are ordered by `public_name`.
   - Pages hold at most `MCP_MAX_TOOLS_PER_PAGE` tools.
   - `nextCursor` is HMAC-signed and bound to the organization and the agent
     (`MCP_CURSOR_SECRET`, required in production). A cursor issued to another
     tenant or agent is rejected with `-32602`.
   - Results carry `ttlMs=0` and `cacheScope=private`, so revoked access
     disappears from the next list.
6. **Existence hiding.** Unknown tools and denied calls return the same
   message. Argument validation runs only after authorization, so an
   unauthorized agent cannot probe a tool's schema. Missing resource
   identifiers go through the audited authorization path and are denied.
7. **Schema bounds.**
   - Only local JSON-pointer `$ref`s are allowed, and nothing is ever fetched.
   - `$id`, `$anchor`, `$dynamic*` and `$recursive*` are rejected.
   - Reference cycles are rejected.
   - At most 2,000 schema nodes after reference expansion.
   - At most 128 `$ref`s and at most 32 branches per `anyOf`/`oneOf`/`allOf`.
   - Regular-expression patterns are at most 512 characters.

   Validators are cached by canonical schema, and validation runs in a worker
   thread so it cannot block the event loop.

## Consequences

- Pre-0008 tool rows whose version lacks an `authorization` block now fail
  closed instead of falling back to the tool row's configuration.
- Discovery visibility is exact for the current adapter, which authorizes by
  resource ID. Namespace-scoped grants do not make a tool visible, because
  `tools/call` cannot match them yet (M9 resource model).
- Discovery evaluates at most 10,000 resource IDs per request. Beyond that it
  hides tools; it does not over-advertise.
- Recursive schemas, such as tree-shaped arguments, are not supported. Python
  `re` patterns can still backtrack; length bounds and a worker thread limit
  the impact but do not remove it.
