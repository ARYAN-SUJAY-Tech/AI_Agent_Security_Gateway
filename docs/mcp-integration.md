# AI Agent Security Gateway --- MCP Integration Specification

**Document:** `mcp-integration.md`\
**Version:** 1.0\
**Status:** Phase 1 integration baseline\
**Last updated:** 10 November 2026\
**Depends on:** `architecture.md`, `security-model.md`,
`database-schema.md`

------------------------------------------------------------------------

## 1. Purpose

This document defines how the AI Agent Security Gateway (ASG) integrates
with the Model Context Protocol (MCP). It specifies the gateway's roles
as both an MCP server and an MCP client, the request lifecycle,
authentication boundaries, tool discovery, invocation enforcement,
upstream connection management, error handling, and protocol-level
security requirements.

The gateway is the policy enforcement point between an AI application
and tools exposed by approved upstream MCP servers. It must not trust an
agent merely because it can connect to an MCP endpoint or has discovered
a tool.

### 1.1 Phase 1 goals

-   Expose a governed MCP server endpoint to an AI application/MCP host.
-   Authenticate the calling agent using a gateway-issued or trusted
    machine identity.
-   Discover only tools that the authenticated agent is eligible to see,
    where practical.
-   Independently authorize every tool invocation.
-   Validate arguments against the gateway-approved tool schema.
-   Execute only through an administrator-approved upstream server and
    tool mapping.
-   Record authorization and execution outcomes in the audit system.
-   Prevent direct caller control over upstream URLs, credentials, tool
    mappings, or authorization requirements.

### 1.2 Out of scope for Phase 1

-   Full support for every MCP transport and SDK version.
-   Arbitrary stdio command execution from tenant-supplied
    configuration.
-   Transparent forwarding of caller bearer tokens to upstream servers.
-   Agent-to-agent delegation and parent-child authority inheritance.
-   Dynamic policy decisions based solely on model-generated reasoning.
-   Treating tool discovery filtering as an authorization mechanism.

------------------------------------------------------------------------

## 2. MCP roles and topology

The gateway participates in two distinct MCP connections.

``` text
                 AI APPLICATION / MCP HOST
             (agent runtime, framework-independent)
                            |
                     MCP Client connection
                            |
                   [ ASG MCP SERVER ]
                            |
            Identity -> Authorization -> Policy
                            |
                  Tool Registry / Router
                            |
                   [ ASG MCP CLIENT ]
                            |
              Approved upstream MCP server
                            |
                       Tool handler
```

### 2.1 Inbound role: MCP server

The gateway exposes an MCP server interface to the AI application. The
application connects as an MCP client.

The gateway is responsible for:

-   Authenticating the workload identity.
-   Associating the connection with a registered agent and organization.
-   Returning an appropriately filtered tool catalogue.
-   Validating every incoming tool call.
-   Enforcing authorization and policy before execution.
-   Returning protocol-compliant results or errors.
-   Producing security audit events.

The gateway does not assume that the MCP host's framework, model,
prompt, or agent description is trustworthy.

### 2.2 Outbound role: MCP client

The gateway connects as an MCP client to administrator-approved upstream
MCP servers.

The gateway is responsible for:

-   Establishing connections only to configured, approved endpoints.
-   Applying outbound network and endpoint restrictions.
-   Authenticating to upstream servers using gateway-managed
    credentials.
-   Discovering upstream capabilities in a controlled
    registration/synchronization workflow.
-   Mapping approved upstream tools to gateway-owned public tool
    definitions.
-   Validating and constraining calls before forwarding.
-   Normalizing upstream results and errors.

The gateway must not accept an upstream endpoint URL, command,
credential reference, or upstream tool name from an agent invocation.

------------------------------------------------------------------------

## 3. Transport and protocol baseline

### 3.1 Initial transport

Phase 1 targets **MCP Streamable HTTP** for the remote gateway endpoint
and remote upstream MCP servers.

The implementation must pin compatible MCP SDK versions and test the
exact protocol behavior. MCP specifications and SDKs evolve;
implementation must follow the version selected in the dependency
lockfile and document upgrades.

The initial service should expose one configured MCP endpoint, for
example:

``` text
POST /mcp
GET  /mcp
DELETE /mcp
```

The exact route and HTTP method behavior must match the pinned MCP SDK's
Streamable HTTP transport implementation. Do not hand-roll partial MCP
framing or session behavior if the SDK already provides a maintained
transport implementation.

### 3.2 Session model

Prefer stateless request handling where supported by the selected SDK
and required feature set. If the SDK or deployment requires stateful
sessions:

-   Generate unpredictable session identifiers.
-   Bind each session to the authenticated agent, organization,
    credential context, and expiry.
-   Never treat possession of a session ID as sufficient authentication.
-   Revalidate identity and authorization on every tool invocation.
-   Reject session reuse across agents or tenants.
-   Expire and clean up abandoned sessions.
-   Do not store bearer tokens in session metadata.

A long-lived MCP connection does not imply a long-lived authorization
decision.

### 3.3 Protocol conformance

Use the official MCP SDK for the selected language/runtime. The
integration must cover at least:

-   `initialize`
-   `notifications/initialized` where applicable
-   `tools/list`
-   `tools/call`
-   transport/session lifecycle supported by the chosen SDK

Other MCP primitives (resources, prompts, sampling, elicitation, roots,
logging) are not automatically exposed. Add them only after defining
their security semantics and audit behavior. Phase 1 is a governed tools
gateway, not an unrestricted proxy for every MCP feature.

------------------------------------------------------------------------

## 4. Authentication and identity binding

### 4.1 Authentication boundary

Authenticate the inbound caller at the HTTP transport boundary before
accepting protected MCP operations. The identity must resolve to:

-   `organization_id`
-   `agent_id`
-   credential or client identity
-   authenticated principal status
-   token/credential validity context

The exact OAuth 2.0 profile and token format are finalized in the API
specification and security ADR. The MCP handler must consume a verified
principal object from trusted authentication middleware; it must not
decode or trust unverified token claims itself.

### 4.2 Identity rules

-   Do not accept `agent_id` or `organization_id` from tool arguments as
    proof of identity.
-   Do not trust headers such as `X-Agent-ID` unless injected by a
    trusted, authenticated proxy with a documented trust boundary.
-   Bind any stateful MCP session to the authenticated principal.
-   Check organization and agent status for each protected invocation.
-   Check credential revocation/expiry according to the chosen
    revocation model.
-   Reject credentials with wrong issuer, audience, signature, expiry,
    not-before, or unsupported algorithm.
-   Do not log bearer tokens, client secrets, private keys, or
    authorization headers.

### 4.3 Upstream authentication

Upstream credentials are gateway-managed. The gateway may use a separate
credential per upstream server or tenant. It must not blindly forward
the inbound agent token to the upstream server.

The upstream credential reference is resolved by a secret-management
adapter at execution time. The plaintext credential must remain in
memory only as long as necessary and must never enter audit metadata,
exception messages, tracing attributes, or application logs.

------------------------------------------------------------------------

## 5. Tool registration and discovery lifecycle

### 5.1 Registration workflow

1.  An authorized administrator creates an upstream server record.
2.  The gateway validates transport configuration and endpoint policy.
3.  A controlled connection test is performed.
4.  The gateway discovers upstream tools using its MCP client.
5.  Discovered tools are treated as untrusted proposals, not
    automatically published.
6.  An administrator reviews the tool name, description, input schema,
    output schema, risk classification, and required permission mapping.
7.  The gateway stores an approved tool definition and immutable
    version.
8.  The tool is enabled only after the required policy and permission
    mapping exist.

No agent can register an upstream server, approve a tool, change its
schema, or change its permission requirement.

### 5.2 Schema trust

Upstream tool schemas are input to the approval workflow, not a runtime
authority source.

-   Validate schemas against the supported JSON Schema dialect and a
    bounded complexity profile.
-   Reject unsupported schema constructs rather than silently weakening
    validation.
-   Limit schema size, nesting depth, regex complexity, and reference
    resolution.
-   Do not fetch arbitrary remote `$ref` URLs during tool invocation.
-   Pin or inline approved schema references.
-   Version schema changes and require reapproval when security-relevant
    fields change.
-   Treat tool descriptions as untrusted text; do not let them modify
    authorization behavior.

### 5.3 Tool discovery filtering

For `tools/list`, return only active tools that the authenticated agent
is potentially eligible to invoke under current tenant configuration.

Filtering improves usability and reduces unnecessary exposure, but it is
not enforcement. Tool lists may become stale, and a caller may manually
construct a `tools/call` request for a tool it never received.

Every `tools/call` must repeat the full authorization process.

### 5.4 Public tool names

The gateway owns the public tool namespace. Public names must be unique
within an organization and map to one approved tool configuration.

The inbound request supplies only the public tool name and arguments.
The gateway resolves:

-   tenant-scoped tool record
-   approved upstream server
-   upstream tool name
-   active tool version
-   input schema
-   operation/permission requirement
-   resource extraction/canonicalization configuration
-   timeout and risk classification

The caller cannot override any of these fields.

------------------------------------------------------------------------

## 6. Tool invocation lifecycle

The following sequence is normative for Phase 1.

``` text
MCP tools/call
      |
      v
1. Transport/authentication middleware
      |
      v
2. Resolve verified principal and tenant
      |
      v
3. Validate agent, organization, credential and session status
      |
      v
4. Resolve active public tool in tenant catalogue
      |
      v
5. Validate arguments against approved input schema
      |
      v
6. Resolve operation and canonical resource identity
      |
      v
7. Load grants and evaluate authorization (default deny)
      |
      v
8. Evaluate deterministic policies
      |
      v
9. Persist authorization decision audit event
      |
      v
10. Resolve upstream endpoint and gateway-held credential
      |
      v
11. Execute approved upstream MCP tool with bounded timeout
      |
      v
12. Validate/normalize result and apply output controls
      |
      v
13. Persist execution outcome audit event
      |
      v
14. Return MCP result or sanitized protocol error
```

### 6.1 Step-by-step requirements

**1--3. Authenticate and validate identity**

Authentication middleware must provide a typed principal. Recheck
mutable status (organization, agent, credential) from an authoritative
source or a cache with a documented and tested revocation bound.

**4. Resolve tool**

Resolve by `(organization_id, public_name)`. A disabled, unknown, or
cross-tenant tool is unavailable. Avoid error messages that reveal
whether another tenant owns a tool with the same name.

**5. Validate arguments**

Validate the complete argument object against the approved tool input
schema. Reject unknown fields unless the schema explicitly allows them.
Enforce request size, nesting, string length, array length, numeric
range, and other resource limits. Schema validation is not
authorization.

**6. Resolve operation and resource**

Use gateway-controlled mapping and extraction rules to derive the
required operation, permission, resource type, and canonical resource
reference. Do not allow the agent to submit a permission code or
override the resource identity used for authorization.

**7--8. Authorize and evaluate policies**

Apply the security model:

-   Default deny.
-   Explicit deny overrides allow.
-   Tenant isolation is mandatory.
-   Only active, unexpired grants apply.
-   Resource scopes must match canonical resource identity.
-   Unsupported or ambiguous scope matching denies.
-   Policy evaluation is deterministic and fail closed.
-   No LLM-generated explanation can grant access.

**9. Persist decision**

Write a security audit event containing correlation ID, authenticated
agent/tenant, tool/version, decision, reason code, policy references,
and safe resource metadata. If required audit persistence fails, do not
execute the upstream tool.

**10--11. Execute**

Use only the configured upstream server and mapped upstream tool.
Enforce connect/read/overall deadlines, response-size limits,
concurrency limits, and cancellation behavior. Never execute arbitrary
shell commands or SQL derived directly from caller input.

**12--13. Process result and audit**

Validate or normalize the upstream result where a schema is configured.
Apply output minimization and redaction controls before returning it.
Record success/failure and duration without storing sensitive raw output
by default.

**14. Return**

Return protocol-compliant content. Avoid leaking upstream hostnames,
stack traces, credentials, internal database details, or policy
implementation internals.

------------------------------------------------------------------------

## 7. Authorization and tool-specific resource extraction

Each tool operation must have a gateway-owned requirement mapping. Use
the normalized `tool_permission_requirements` table from
`database-schema.md`.

The tool registration configuration must also define how the target
resource is derived. Examples:

  -------------------------------------------------------------------------------------------
  Tool operation         Required permission            Resource type       Resource source
  ---------------------- ------------------------------ ------------------- -----------------
  `get_employee`         `database.read`                `employee_record`   Validated
                                                                            `employee_id`
                                                                            argument

  `get_invoice`          `database.read`                `invoice`           Validated
                                                                            `invoice_id`
                                                                            argument

  `get_service_status`   `infrastructure.status.read`   `service`           Validated service
                                                                            identifier
  -------------------------------------------------------------------------------------------

These examples are illustrative. The gateway must not hardcode these
business domains into its core authorization engine.

Resource extraction requirements:

1.  Use a versioned, administrator-approved extraction rule.
2.  Validate the source argument exists and has the expected type.
3.  Canonicalize the identifier according to the resource type's rules.
4.  Resolve ownership/tenant association from a trusted data source
    where required.
5.  Compare against explicit scopes using exact semantics.
6.  Deny if resource identity cannot be established.

A tool that accepts a broad query (for example, "list all records")
needs an explicit collection-level permission and scope model. Do not
treat the absence of a resource ID as an unrestricted resource scope.

------------------------------------------------------------------------

## 8. Upstream server connection management

### 8.1 Approved endpoints

For Streamable HTTP upstreams:

-   Require HTTPS outside local development.
-   Apply an outbound host/IP allowlist or equivalent
    administrator-controlled egress policy.
-   Block loopback, link-local, private, metadata-service, and otherwise
    prohibited destinations unless explicitly required and approved for
    a controlled deployment.
-   Resolve DNS safely and defend against DNS rebinding and
    redirect-based SSRF.
-   Revalidate redirect targets; preferably disable redirects unless
    required.
-   Set connection, read, and total request timeouts.
-   Bound response size and decompressed size.
-   Do not permit arbitrary URL overrides at invocation time.

The gateway must not assume that a syntactically valid URL is safe.

### 8.2 Connection pooling and lifecycle

-   Reuse MCP client sessions/connections where supported and safe.
-   Scope connections to the correct organization and upstream
    credential context.
-   Do not share authenticated sessions across tenants.
-   Reconnect with bounded exponential backoff and jitter.
-   Apply circuit-breaking or temporary health suppression after
    repeated upstream failures.
-   Close sessions and transports cleanly during shutdown.
-   Bound the number of concurrent sessions and in-flight calls.
-   Avoid holding database transactions while waiting for upstream
    responses.

### 8.3 Credential injection

Resolve secret references through a dedicated interface, for example:

``` python
class SecretProvider(Protocol):
    async def get_secret(self, secret_ref: str) -> str:
        ...
```

The actual implementation may initially use a local development secret
store, but production deployments must use an appropriate managed secret
store or encrypted secret-management service. Do not place plaintext
upstream credentials in `upstream_servers.configuration`.

### 8.4 Stdio upstreams

Stdio is not part of the Phase 1 remote baseline. If added later:

-   Execute only administrator-approved, pre-registered binaries or
    container images.
-   Never accept a command or argument vector from an agent request.
-   Run with a dedicated unprivileged identity and constrained
    filesystem/network access.
-   Apply CPU, memory, process, and execution-time limits.
-   Capture and sanitize stderr.
-   Terminate child processes and descendants reliably.
-   Audit process lifecycle and configuration changes.

------------------------------------------------------------------------

## 9. Error handling and protocol mapping

The gateway must distinguish protocol errors from security decisions and
upstream execution failures without exposing sensitive details.

  -----------------------------------------------------------------------
  Condition                           Gateway behavior
  ----------------------------------- -----------------------------------
  Missing/invalid authentication      Reject at HTTP authentication
                                      boundary

  Inactive/revoked identity           Reject; record safe security event

  Unknown or disabled public tool     Return a non-disclosing
                                      tool-unavailable error

  Invalid arguments                   Return a validation error; do not
                                      call upstream

  Authorization denied                Return a generic permission-denied
                                      result/error; audit detailed reason
                                      internally

  Policy denied                       Return permission denied; audit
                                      policy reference and reason code

  Audit persistence unavailable       Fail closed; do not execute

  Upstream unavailable/timeout        Return sanitized
                                      upstream-unavailable error

  Upstream protocol violation         Terminate/mark connection
                                      unhealthy; return sanitized error

  Invalid upstream result             Reject or safely normalize; audit
                                      result-validation failure

  Internal exception                  Return generic internal error;
                                      retain redacted diagnostic details
                                      internally
  -----------------------------------------------------------------------

Use MCP/JSON-RPC error structures supported by the pinned SDK. Do not
invent custom protocol envelopes that break client interoperability.

Do not expose whether a denied request failed due to a missing
permission, explicit deny, cross-tenant object, or hidden tool existence
unless the caller is authorized to see that detail.

------------------------------------------------------------------------

## 10. Output controls and data minimization

Phase 1 must not assume that a successful upstream response is safe to
return.

-   Enforce maximum response bytes and content-item counts.
-   Reject malformed or unsupported content structures.
-   Apply configured field-level minimization where supported.
-   Avoid returning internal stack traces, secrets, connection metadata,
    or unrelated records.
-   Preserve protocol-required content semantics.
-   Record safe result metadata such as size, content type, and
    validation outcome.
-   Do not persist full tool output by default.

Sensitive-data detection and semantic DLP are planned for Phase 2. Phase
1 still needs basic deterministic redaction for known secrets and strict
response-size controls.

------------------------------------------------------------------------

## 11. Audit event contract

Every protected tool invocation must produce a correlated sequence of
events. At minimum:

### Authorization decision event

-   `correlation_id`
-   `organization_id`
-   `agent_id`
-   `credential_id` where available
-   `event_type = tool.authorization`
-   `outcome = success` or `denied`
-   `reason_code`
-   `tool_id`
-   `tool_version_id`
-   applicable policy reference/version
-   canonical resource type and safe resource reference/hash
-   timestamp

### Execution outcome event

-   same `correlation_id`
-   `event_type = tool.execution`
-   `outcome = success`, `failure`, or `error`
-   safe upstream error code, if applicable
-   duration
-   response size/content metadata
-   timestamp

Do not store raw authorization headers, bearer tokens, full secrets, or
unrestricted raw tool arguments/results. The audit schema and retention
controls are defined in `database-schema.md` and `security-model.md`.

------------------------------------------------------------------------

## 12. Concurrency, timeouts, and cancellation

Each tool has a configured maximum timeout, subject to a gateway-wide
hard ceiling.

-   Apply per-agent, per-tenant, per-upstream, and global concurrency
    limits.
-   Use bounded queues; reject overload rather than accumulating
    unbounded work.
-   Propagate cancellation when the MCP client disconnects, where
    supported.
-   If upstream cancellation is unavailable, stop waiting and ensure the
    upstream operation cannot exceed its configured deadline.
-   Use idempotency controls for operations where retries could
    duplicate side effects.
-   Do not automatically retry non-idempotent tool calls.
-   Retry only safe connection/setup operations or explicitly idempotent
    operations with a bounded policy.
-   Record timeout and cancellation outcomes in audit events.

Rate limiting and advanced quotas may be expanded in Phase 4, but basic
bounded concurrency and request-size limits are required in Phase 1.

------------------------------------------------------------------------

## 13. Observability

Emit structured logs and metrics with correlation IDs. Never use
credentials, raw arguments, or sensitive resource identifiers as metric
labels.

Recommended metrics:

-   inbound MCP requests by method and outcome
-   tool discovery count and latency
-   tool invocation count by tool ID and outcome
-   authorization allow/deny count by reason code
-   upstream connection health and latency
-   timeout, cancellation, and protocol-error counts
-   audit write failures
-   active sessions and in-flight calls

Use bounded-cardinality labels. Correlation IDs belong in logs/traces,
not metric labels. Apply redaction before telemetry export.

------------------------------------------------------------------------

## 14. Required security tests

The integration test suite must include:

1.  Unauthenticated HTTP requests cannot invoke protected tools.
2.  An authenticated agent cannot impersonate another agent using
    request arguments or headers.
3.  A session cannot be reused by another agent or organization.
4.  An agent cannot invoke a tool omitted from its discovery list unless
    independently authorized; in all cases, direct invocation must still
    pass full authorization.
5.  A tool from another tenant cannot be resolved or invoked.
6.  A disabled tool or upstream server cannot execute.
7.  Invalid or oversized arguments are rejected before upstream
    execution.
8.  Agent-supplied endpoint URLs, upstream names, credential references,
    and permission codes are ignored or rejected.
9.  Explicit deny overrides allow.
10. A missing, expired, or ambiguous resource scope denies.
11. Audit database failure prevents execution.
12. Upstream timeout and protocol errors are sanitized and audited.
13. Malicious redirects, DNS rebinding patterns, and private/metadata IP
    destinations are blocked by endpoint policy.
14. Upstream credentials never appear in logs, traces, audit records, or
    client responses.
15. Oversized or malformed upstream output is safely rejected.
16. Concurrent calls respect configured limits.
17. Cancellation and shutdown clean up sessions and in-flight tasks
    safely.

------------------------------------------------------------------------

## 15. Suggested Python module boundaries

A framework-independent core should sit behind the MCP transport
adapter.

``` text
app/
  api/
    mcp_http.py                 # HTTP transport wiring and auth dependency
  mcp/
    server.py                   # MCP server construction and handlers
    client.py                   # MCP upstream client adapter
    schemas.py                  # Protocol-facing validation models
    errors.py                   # MCP/JSON-RPC error mapping
  identity/
    principal.py                # Verified principal model
    authentication.py           # Token/credential verification
  agents/
    service.py
    repository.py
  authorization/
    engine.py                   # Deterministic authorization orchestration
    grants.py
    resource_scopes.py          # Canonical resource scope matching
  policies/
    engine.py
    repository.py
  tools/
    registry.py
    service.py
    schemas.py
    resource_resolver.py
  upstream/
    manager.py
    endpoint_policy.py          # SSRF/egress validation
    secrets.py
  audit/
    service.py
    repository.py
  observability/
    logging.py
    metrics.py
```

The MCP handler should orchestrate services, not contain SQL queries or
duplicate authorization logic. The same authorization service should be
callable by future non-MCP adapters.

------------------------------------------------------------------------

## 16. Phase 1 acceptance criteria

The MCP integration is ready when:

-   An MCP client can initialize against the gateway using the selected
    Streamable HTTP transport.
-   Authentication binds the connection/request to a verified registered
    agent.
-   `tools/list` returns only active, potentially authorized tools for
    that agent.
-   `tools/call` performs independent identity, schema, authorization,
    policy, and audit checks.
-   Every call executes only against the administrator-approved upstream
    mapping.
-   Caller-supplied endpoint, credential, permission, or tenant
    overrides cannot influence execution.
-   Cross-tenant calls, disabled identities, invalid arguments, and
    unauthorized resource access are denied.
-   Required audit persistence precedes execution.
-   Upstream errors and outputs are bounded and sanitized.
-   Integration and adversarial tests cover the cases in Section 14.
-   The implementation uses a pinned, maintained MCP SDK and passes
    protocol interoperability tests.

------------------------------------------------------------------------

## 17. Decisions to finalize before implementation

The API specification and implementation ADRs must finalize:

1.  Exact MCP SDK and version.
2.  Exact Streamable HTTP route and session/stateless configuration.
3.  OAuth 2.0 machine authentication profile, issuer, audience, and
    token claims.
4.  Whether the gateway endpoint is tenant-specific or uses a single
    shared endpoint with token-derived tenant context.
5.  Upstream credential types and secret provider.
6.  Supported JSON Schema dialect and schema validation library.
7.  Tool resource extraction configuration format.
8.  Upstream egress allowlist and deployment network controls.
9.  Exact error mapping for the selected SDK.
10. Audit retention and external tamper-evidence requirements.

Unresolved security-sensitive choices must not be filled with permissive
behavior. The implementation must default to deny and document decisions
in version-controlled ADRs.

------------------------------------------------------------------------

## 18. Next document

The next document is **`api-specification.md`**, defining the gateway's
control-plane REST APIs, agent registration and credential lifecycle,
administrator operations, MCP endpoint authentication contract,
request/response models, status codes, and API-level authorization
requirements.

------------------------------------------------------------------------

## 19. Milestone 6 implementation profile

The implementation profile is recorded in ADR 0006 and amended by the
Milestone 6 hardening ADRs 0007 (egress), 0008 (invocation outcomes and
bounded responses) and 0009 (active versions and discovery).

- Official Python SDK: `mcp==2.3.0`, pinned together with `mcp-types`,
  `httpx2` and `httpcore2`. The low-level `Server` API serves dynamic,
  database-backed tool catalogues. Both protocol eras work: 2026-07-28
  (`server/discover`) and the legacy `initialize` handshake.
- Inbound endpoint: `/mcp`, Streamable HTTP, stateless, JSON response mode.
  The SDK rejects `Mcp-Method` and `Mcp-Name` headers that do not match the
  body.
- Authentication: the existing gateway opaque bearer credential, revalidated
  on every HTTP exchange. This is not an OAuth 2.0 profile.
- Tool versions: one explicit active version per tool
  (`tools.active_version_id`). Discovery and execution use only that version.
- Discovery: deny-aware, ordered by public name, with signed tenant- and
  agent-bound cursors, `ttlMs=0` and `cacheScope=private`.
- Invocation order:
  1. resolve the tool;
  2. authorize, with the audit committed first;
  3. validate arguments;
  4. run pre-dispatch checks;
  5. commit a `tool.dispatch` event;
  6. make exactly one upstream call;
  7. record a terminal `tool.execution` event of `success`, `failure` or
     `unknown`.
- Input schema: JSON Schema Draft 2020-12, local JSON-pointer references
  only, with bounded size, depth, expansion, branches, references and
  patterns.
- Upstream egress:
  - an exact `(scheme, host, port)` allowlist;
  - pinned connections in direct mode;
  - a Squid egress proxy in proxy mode, required in production;
  - no environment proxies, no redirects, no compressed bodies;
  - streaming size limits.
- Upstream credentials: configured secret references fail closed until the
  Milestone 8 secret provider.
- Multi-round-trip `input_required` results from upstreams are refused, never
  replayed.
- Tool discovery from upstreams returns proposals only and does not
  auto-approve or publish tools.

Release evidence and remaining limitations: `docs/m6-review.md` and
`docs/operations/runbook.md`.
