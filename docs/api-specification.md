# AI Agent Security Gateway --- API Specification

**Document:** `api-specification.md`\
**Version:** 1.0\
**Status:** Phase 1 API baseline\
**Last updated:** 10 November 2026\
**Depends on:** `architecture.md`, `security-model.md`,
`database-schema.md`, `mcp-integration.md`

------------------------------------------------------------------------

## 1. Purpose and API boundaries

This document defines the Phase 1 HTTP control-plane API for the AI
Agent Security Gateway (ASG), including organization administration,
agent registration, credential lifecycle, role and grant administration,
upstream MCP server registration, tool approval, and operational health
endpoints.

The MCP data plane is specified in `mcp-integration.md`. The control
plane manages configuration and identities; the data plane authenticates
agents and mediates tool calls.

### 1.1 API design principles

-   Version all public REST endpoints under `/api/v1`.
-   Use JSON request and response bodies unless a route explicitly
    specifies otherwise.
-   Authenticate human administrators separately from agent workloads.
-   Derive tenant context from the authenticated administrator
    membership or verified agent principal; never trust a tenant ID
    supplied in a body as authority.
-   Apply authorization to every control-plane operation.
-   Use stable machine-readable error codes.
-   Validate inputs strictly and reject unknown security-sensitive
    fields.
-   Never return stored secret verifiers, signing keys, or upstream
    credentials.
-   Use pagination for collection endpoints.
-   Use idempotency keys for non-idempotent provisioning operations
    where retries could create duplicate resources.
-   Generate a correlation ID for every request and propagate it into
    logs and audit events.

### 1.2 API planes

  ------------------------------------------------------------------------------
  Plane             Caller                  Purpose           Authentication
  ----------------- ----------------------- ----------------- ------------------
  Control plane     Human administrator     Manage            External
                                            organizations,    OIDC/OAuth2
                                            agents, roles,    identity, mapped
                                            tools, policies   to admin
                                                              membership

  Data plane        Registered agent        Discover and      Machine identity
                    runtime / MCP host      invoke governed   token/credential
                                            tools             

  Internal          Gateway services        Database, secret  Service identity /
                                            provider,         deployment
                                            upstream MCP      credentials
                                            clients           

  Operations        Load                    Liveness and      Restricted network
                    balancer/orchestrator   readiness probes  access; no
                                                              sensitive detail
  ------------------------------------------------------------------------------

The exact machine-token profile is a security ADR dependency. This
document defines the application contract independently of the final
issuer implementation.

------------------------------------------------------------------------

## 2. Base URLs and common conventions

### 2.1 Base paths

``` text
Control plane: /api/v1
MCP data plane: /mcp
Health:         /health/live
                /health/ready
```

Deployments may place these behind a configured external base URL or
reverse proxy. The application must validate trusted proxy configuration
and must not trust arbitrary forwarded headers.

### 2.2 Headers

  ----------------------------------------------------------------------------------
  Header                             Direction               Requirement
  ---------------------------------- ----------------------- -----------------------
  `Authorization: Bearer <token>`    Request                 Required for
                                                             authenticated routes

  `Content-Type: application/json`   Request                 Required for JSON
                                                             bodies

  `Accept: application/json`         Request                 Recommended

  `X-Request-ID`                     Request/response        Optional caller
                                                             correlation value;
                                                             validate
                                                             length/characters

  `X-Correlation-ID`                 Internal/response       Gateway-generated or
                                                             validated correlation
                                                             identifier

  `Idempotency-Key`                  Request                 Required on designated
                                                             provisioning/creation
                                                             operations

  `ETag` / `If-Match`                Response/request        Used for optimistic
                                                             concurrency on mutable
                                                             configuration
  ----------------------------------------------------------------------------------

A caller-supplied request ID is untrusted metadata. It must be
length-limited and sanitized before logging. The gateway-generated
correlation ID is authoritative for internal tracing and audit.

### 2.3 Pagination

Collection endpoints use:

``` text
?limit=50&cursor=<opaque-cursor>
```

-   Default `limit`: 50
-   Maximum `limit`: 200
-   Cursor is opaque, signed or server-side validated, and bound to the
    tenant and query filters.
-   Responses include `items` and `next_cursor`.
-   Do not use offset pagination for high-volume audit data.

Example:

``` json
{
  "items": [],
  "next_cursor": null
}
```

### 2.4 Timestamps

All timestamps use RFC 3339 UTC, for example:

``` text
2026-11-10T12:30:00Z
```

The API rejects naive timestamps where an offset is required.

------------------------------------------------------------------------

## 3. Authentication and authorization contracts

### 3.1 Administrator authentication

Administrators authenticate through a configured external identity
provider using OIDC/OAuth2. The gateway validates the token and maps the
trusted issuer/subject pair to `admin_users.external_subject`, then
resolves an active `admin_memberships` row for the requested tenant
context.

The gateway must validate signature, issuer, audience, expiry,
not-before, and permitted algorithms. It must not accept an
administrator role from untrusted token fields unless those claims are
explicitly mapped and verified under a documented trust model.

For Phase 1, a user may belong to multiple organizations. The API may
use a tenant context header or path selector, but the selected
organization must be checked against the authenticated user's active
memberships. The selector is a context choice, not proof of membership.

### 3.2 Agent authentication

The agent data plane authenticates using the machine identity profile
finalized in an ADR. The resulting verified principal contains:

``` json
{
  "organization_id": "uuid",
  "agent_id": "uuid",
  "credential_id": "uuid",
  "principal_type": "agent",
  "authenticated_at": "2026-11-10T12:30:00Z"
}
```

This object is internal middleware output, not a request body accepted
from the caller.

### 3.3 Control-plane authorization

Administrative operations require an active membership and sufficient
role:

  -----------------------------------------------------------------------
  Role                                Typical authority
  ----------------------------------- -----------------------------------
  `owner`                             Full tenant administration,
                                      membership and lifecycle controls

  `admin`                             Manage agents, credentials, roles,
                                      tools, and policies within tenant
                                      limits

  `operator`                          Operational tasks explicitly
                                      granted; no role/permission
                                      escalation

  `auditor`                           Read-only access to configuration
                                      and audit records
  -----------------------------------------------------------------------

The exact role matrix must be encoded in server-side
dependencies/services and tested. An operator cannot grant itself admin
privileges. An auditor cannot mutate configuration.

### 3.4 Agent authorization

Agents do not call control-plane endpoints. Agent permissions are
evaluated at every MCP tool invocation using the authorization engine.
An agent cannot create or modify its own roles, grants, tools, or policy
configuration.

------------------------------------------------------------------------

## 4. Standard response and error formats

### 4.1 Success envelope

For ordinary control-plane responses:

``` json
{
  "data": {},
  "request_id": "req_...",
  "correlation_id": "uuid"
}
```

Collection endpoints return:

``` json
{
  "data": {
    "items": [],
    "next_cursor": null
  },
  "request_id": "req_...",
  "correlation_id": "uuid"
}
```

Do not wrap MCP protocol responses in this envelope. The MCP endpoint
must follow MCP transport/protocol requirements.

### 4.2 Error envelope

``` json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "The request is invalid.",
    "details": [
      {
        "field": "name",
        "code": "INVALID_LENGTH"
      }
    ]
  },
  "request_id": "req_...",
  "correlation_id": "uuid"
}
```

Error details must not reveal secret values, cross-tenant resource
existence, internal SQL, stack traces, upstream hostnames, or
authorization internals.

### 4.3 Standard status codes

  Status   Meaning
  -------- ------------------------------------------------------
  `200`    Successful read/update/action
  `201`    Resource created
  `202`    Accepted asynchronous operation
  `204`    Successful operation with no body
  `400`    Malformed request
  `401`    Missing or invalid authentication
  `403`    Authenticated but not authorized
  `404`    Resource absent or intentionally undisclosed
  `409`    Conflict, duplicate, or invalid lifecycle transition
  `412`    `If-Match` precondition failed
  `422`    Semantically invalid request
  `429`    Rate/concurrency limit exceeded
  `500`    Unexpected internal error
  `503`    Required dependency unavailable

Use `404` rather than `403` where disclosing the existence of a
cross-tenant resource would leak information. Keep internal audit reason
codes more specific.

------------------------------------------------------------------------

## 5. Resource identifiers and lifecycle

All resource IDs are UUIDs generated by the gateway. IDs are immutable
and must not be reused.

Security-sensitive resources should be disabled or revoked rather than
deleted. Destructive deletion, if later supported, must have explicit
authorization, retention, and audit semantics.

Agent lifecycle:

``` text
pending -> active -> disabled
    |         |          |
    +---------+----------+----> revoked (terminal)
```

A disabled agent may be reactivated by an authorized administrator after
required checks. A revoked agent is terminal; create a new agent
identity if a replacement is needed.

Credential lifecycle:

``` text
active -> revoked
   |
   +----> expired (time-derived or persisted status)
```

Credential rotation provisions a new credential before revoking the old
one, allowing controlled overlap. The overlap window must be bounded and
audited.

Tool lifecycle:

``` text
disabled -> active -> disabled
```

An upstream server must be active before its tools can execute.

Policy lifecycle:

``` text
draft -> active -> disabled/retired
```

Policy versions should be immutable; edits create a new version.

------------------------------------------------------------------------

## 6. Endpoint catalogue

The following endpoint set is the Phase 1 target. Routes are
illustrative but normative once adopted in implementation.

### 6.1 Organization and current administrator context

  -------------------------------------------------------------------------------------------------
  Method            Path                                        Purpose           Role
  ----------------- ------------------------------------------- ----------------- -----------------
  `GET`             `/api/v1/me`                                Current admin     Any authenticated
                                                                identity and      admin
                                                                memberships       

  `GET`             `/api/v1/organizations`                     List caller's     Any authenticated
                                                                organizations     admin

  `GET`             `/api/v1/organizations/{organization_id}`   Read tenant       Active member
                                                                details           

  `PATCH`           `/api/v1/organizations/{organization_id}`   Update allowed    Owner
                                                                tenant            
                                                                metadata/status   
  -------------------------------------------------------------------------------------------------

Organization suspension must require owner authority,
confirmation/precondition, and audit. Suspending an organization blocks
its agents and administrative operations except recovery operations
permitted to platform operators.

### 6.2 Agent management

  -------------------------------------------------------------------------------------------------------------------------------------
  Method            Path                                                             Purpose                     Role
  ----------------- ---------------------------------------------------------------- --------------------------- ----------------------
  `POST`            `/api/v1/agents`                                                 Register an agent           Owner/admin

  `GET`             `/api/v1/agents`                                                 List agents                 Member, subject to
                                                                                                                 role

  `GET`             `/api/v1/agents/{agent_id}`                                      Get agent details           Member

  `PATCH`           `/api/v1/agents/{agent_id}`                                      Update                      Owner/admin
                                                                                     name/description/metadata   

  `POST`            `/api/v1/agents/{agent_id}/activate`                             Activate pending/disabled   Owner/admin
                                                                                     agent                       

  `POST`            `/api/v1/agents/{agent_id}/disable`                              Disable agent               Owner/admin/operator
                                                                                                                 if granted

  `POST`            `/api/v1/agents/{agent_id}/revoke`                               Permanently revoke agent    Owner

  `GET`             `/api/v1/agents/{agent_id}/credentials`                          List credential metadata    Owner/admin

  `POST`            `/api/v1/agents/{agent_id}/credentials`                          Issue credential            Owner/admin

  `POST`            `/api/v1/agents/{agent_id}/credentials/{credential_id}/rotate`   Rotate credential           Owner/admin

  `POST`            `/api/v1/agents/{agent_id}/credentials/{credential_id}/revoke`   Revoke credential           Owner/admin
  -------------------------------------------------------------------------------------------------------------------------------------

#### Register agent

`POST /api/v1/agents`

Headers:

``` text
Authorization: Bearer <administrator-token>
Idempotency-Key: <unique-value>
```

Request:

``` json
{
  "name": "Customer Support Assistant",
  "description": "Handles approved customer support workflows.",
  "framework": "langgraph",
  "runtime_metadata": {
    "environment": "staging"
  }
}
```

The tenant is resolved from the selected, authorized organization
context. `framework` and metadata are descriptive only.

Response `201`:

``` json
{
  "data": {
    "id": "agent-uuid",
    "name": "Customer Support Assistant",
    "status": "pending",
    "created_at": "2026-11-10T12:30:00Z"
  },
  "request_id": "req_...",
  "correlation_id": "uuid"
}
```

The agent is not active until credentials and required authorization
configuration are provisioned.

#### Issue agent credential

`POST /api/v1/agents/{agent_id}/credentials`

Request:

``` json
{
  "credential_type": "opaque_secret",
  "expires_at": "2027-02-10T00:00:00Z"
}
```

Response `201` (secret shown once):

``` json
{
  "data": {
    "credential_id": "credential-uuid",
    "credential_type": "opaque_secret",
    "client_id": "public-lookup-id",
    "client_secret": "one-time-secret-value",
    "expires_at": "2027-02-10T00:00:00Z"
  },
  "request_id": "req_...",
  "correlation_id": "uuid"
}
```

Security requirements:

-   Return the secret only once over TLS.
-   Do not store the plaintext secret.
-   Do not log or include it in audit metadata.
-   Do not allow the secret to be retrieved again.
-   Use a high-entropy random value generated by a cryptographically
    secure RNG.
-   Store only a suitable verifier/hash and non-secret fingerprint.
-   Protect the response from caching (`Cache-Control: no-store`).
-   Require explicit confirmation or a short-lived display workflow in
    the UI.
-   If the response is lost, revoke and issue a new credential; do not
    recover the old secret.

The exact credential type and authentication flow depend on the
machine-authentication ADR.

#### Rotate credential

Rotation issues a new credential and records a bounded overlap period.
The request may specify an overlap duration within a server-enforced
maximum. The old credential is revoked automatically at the end of the
overlap or immediately on request.

Never accept a client-provided arbitrary expiry beyond tenant/platform
policy.

### 6.3 Role and permission administration

  -----------------------------------------------------------------------------------------------------
  Method            Path                                            Purpose           Role
  ----------------- ----------------------------------------------- ----------------- -----------------
  `GET`             `/api/v1/permissions`                           List canonical    Member
                                                                    permissions       

  `POST`            `/api/v1/roles`                                 Create tenant     Owner/admin
                                                                    role              

  `GET`             `/api/v1/roles`                                 List roles        Member

  `GET`             `/api/v1/roles/{role_id}`                       Get role and      Member
                                                                    permissions       

  `PATCH`           `/api/v1/roles/{role_id}`                       Update role       Owner/admin
                                                                    metadata          

  `PUT`             `/api/v1/roles/{role_id}/permissions`           Replace role      Owner/admin
                                                                    permission set    

  `POST`            `/api/v1/agents/{agent_id}/roles`               Assign role       Owner/admin

  `DELETE`          `/api/v1/agents/{agent_id}/roles/{role_id}`     Remove role       Owner/admin
                                                                    assignment        

  `POST`            `/api/v1/agents/{agent_id}/grants`              Create scoped     Owner/admin
                                                                    direct grant/deny 

  `GET`             `/api/v1/agents/{agent_id}/grants`              List scoped       Member
                                                                    grants            

  `DELETE`          `/api/v1/agents/{agent_id}/grants/{grant_id}`   Remove grant      Owner/admin
  -----------------------------------------------------------------------------------------------------

Permission assignment must validate that every permission code exists in
the canonical permission catalogue. Unknown permissions are rejected.
Deny entries are supported and take precedence over allows.

Example role creation:

``` json
{
  "name": "Support Read Only",
  "description": "Read access to explicitly scoped support records.",
  "permissions": [
    {
      "code": "database.read",
      "effect": "allow"
    }
  ]
}
```

Example scoped grant:

``` json
{
  "permission_code": "database.read",
  "effect": "allow",
  "resource_type": "customer_record",
  "resource_scope": {
    "mode": "allowlist",
    "resource_ids": ["customer-1001", "customer-1002"]
  },
  "expires_at": "2026-12-10T00:00:00Z"
}
```

The API must reject unsupported scope modes and malformed resource IDs.
A role permission alone must not silently become unrestricted access to
every resource. The authorization engine must combine action entitlement
with a valid resource scope.

### 6.4 Upstream MCP server management

> **Implementation status (Milestone 7).** Implemented as described in
> `docs/control-plane.md` and ADR 0010, with these differences:
> - every mutating call requires a `reason`;
> - updates and state changes require `If-Match`;
> - lifecycle actions are `/enable`, `/disable` and a terminal `/revoke`;
> - credential references cannot be set until Milestone 8;
> - the `/test` connection endpoint is not implemented.

  ------------------------------------------------------------------------------------------------------------------
  Method            Path                                                    Purpose           Role
  ----------------- ------------------------------------------------------- ----------------- ----------------------
  `POST`            `/api/v1/upstream-servers`                              Register upstream Owner/admin
                                                                            MCP server        

  `GET`             `/api/v1/upstream-servers`                              List upstream     Member
                                                                            servers           

  `GET`             `/api/v1/upstream-servers/{server_id}`                  Get server        Member
                                                                            metadata          

  `PATCH`           `/api/v1/upstream-servers/{server_id}`                  Update approved   Owner/admin
                                                                            configuration     

  `POST`            `/api/v1/upstream-servers/{server_id}/test`             Test connection   Owner/admin/operator
                                                                                              if granted

  `POST`            `/api/v1/upstream-servers/{server_id}/discover-tools`   Discover tool     Owner/admin
                                                                            proposals         

  `POST`            `/api/v1/upstream-servers/{server_id}/disable`          Disable upstream  Owner/admin
                                                                            server            
  ------------------------------------------------------------------------------------------------------------------

Register request (remote Streamable HTTP):

``` json
{
  "name": "Internal CRM MCP",
  "transport": "streamable_http",
  "endpoint_url": "https://mcp.example.internal/mcp",
  "credential_secret_ref": "secret://tenant/upstreams/crm",
  "configuration": {
    "connect_timeout_ms": 3000,
    "request_timeout_ms": 15000
  }
}
```

Security requirements:

-   Validate URL scheme, hostname, DNS resolution, IP ranges, redirects,
    and egress policy.
-   HTTPS is required outside local development.
-   The secret reference must resolve only through the configured secret
    provider and must be authorized for the tenant.
-   Never accept plaintext upstream credentials in this endpoint.
-   Do not allow arbitrary stdio commands in Phase 1.
-   The endpoint must be revalidated when configuration changes and
    before connection if DNS/egress policy requires it.

Tool discovery returns proposals only. It must not automatically enable
tools.

### 6.5 Tool approval and management

> **Implementation status (Milestone 7).** Tool approval is a versioned
> lifecycle (`POST /tools`, then `POST /tools/{id}/versions`, `…/approve`,
> `…/activate` and `…/revoke`) bound to the digest of a discovered proposal,
> rather than a single `POST`/`PATCH`. Proposals can be read by every role so
> that approvers can review them. See ADR 0010 and `docs/control-plane.md`.

  ------------------------------------------------------------------------------------------
  Method            Path                                Purpose            Role
  ----------------- ----------------------------------- ------------------ -----------------
  `GET`             `/api/v1/tool-proposals`            List discovered,   Owner/admin
                                                        unapproved tools   

  `POST`            `/api/v1/tools`                     Approve/register a Owner/admin
                                                        tool               

  `GET`             `/api/v1/tools`                     List gateway tools Member

  `GET`             `/api/v1/tools/{tool_id}`           Get tool details   Member

  `PATCH`           `/api/v1/tools/{tool_id}`           Create a new       Owner/admin
                                                        approved           
                                                        version/update     
                                                        metadata           

  `POST`            `/api/v1/tools/{tool_id}/enable`    Enable tool        Owner/admin

  `POST`            `/api/v1/tools/{tool_id}/disable`   Disable tool       Owner/admin
  ------------------------------------------------------------------------------------------

A tool approval request must identify an existing tenant-owned upstream
server and an upstream tool name discovered from that server. The
administrator explicitly approves:

-   public tool name
-   description
-   input/output schema
-   risk class
-   timeout
-   operation-to-permission mapping
-   resource extraction rule
-   output minimization configuration

The caller cannot supply an arbitrary upstream endpoint or permission
mapping at invocation time.

### 6.6 Policy management

  -----------------------------------------------------------------------------------------------
  Method            Path                                      Purpose           Role
  ----------------- ----------------------------------------- ----------------- -----------------
  `POST`            `/api/v1/policies`                        Create draft      Owner/admin
                                                              policy            

  `GET`             `/api/v1/policies`                        List policies     Member

  `GET`             `/api/v1/policies/{policy_id}`            Read              Member
                                                              policy/version    

  `POST`            `/api/v1/policies/{policy_id}/activate`   Activate approved Owner/admin
                                                              version           

  `POST`            `/api/v1/policies/{policy_id}/disable`    Disable policy    Owner/admin

  `POST`            `/api/v1/policies/{policy_id}/versions`   Create immutable  Owner/admin
                                                              new version       
  -----------------------------------------------------------------------------------------------

Policy definitions must be validated against a strict deterministic
schema. Arbitrary executable code, Python expressions, SQL, shell
commands, or model-generated policy logic are prohibited. Activation
should validate that the policy is evaluable and does not weaken
mandatory default-deny controls.

### 6.7 Audit and operational visibility

  ----------------------------------------------------------------------------------------------------
  Method            Path                                       Purpose           Role
  ----------------- ------------------------------------------ ----------------- ---------------------
  `GET`             `/api/v1/audit-events`                     Search tenant     Owner/admin/auditor
                                                               audit events      

  `GET`             `/api/v1/audit-events/{event_id}`          Read safe event   Owner/admin/auditor
                                                               details           

  `GET`             `/api/v1/agents/{agent_id}/audit-events`   Agent-filtered    Owner/admin/auditor
                                                               audit history     

  `GET`             `/health/live`                             Process liveness  Orchestrator

  `GET`             `/health/ready`                            Dependency        Orchestrator
                                                               readiness         
  ----------------------------------------------------------------------------------------------------

Audit filters should support bounded time ranges, event type, actor,
tool, outcome, and correlation ID. Validate filters and enforce tenant
scoping in the query. Do not permit arbitrary SQL-like filter
expressions.

Readiness may check database and required dependencies but must not
return credentials, internal topology, or detailed exception messages.
Liveness should not fail merely because a downstream optional service is
unavailable.

------------------------------------------------------------------------

## 7. MCP data-plane contract

The MCP endpoint is not a conventional REST API and must follow the
pinned MCP SDK's Streamable HTTP behavior.

### 7.1 Authentication

The inbound HTTP request must carry the configured machine
credential/token. Authentication middleware resolves a verified agent
principal before protected operations proceed.

### 7.2 Supported operations

Phase 1 supports:

-   MCP initialization
-   `tools/list`
-   `tools/call`

Other MCP primitives remain disabled until their security semantics are
designed.

### 7.3 `tools/list`

Return active gateway public tools potentially available to the
authenticated agent. This list is advisory. It must not be treated as a
grant or cached as permanent authority.

### 7.4 `tools/call`

The handler accepts only the public tool name and argument object
defined by MCP. It must not accept caller-supplied:

-   organization ID as authority
-   agent ID as authority
-   upstream endpoint or server ID
-   upstream tool name override
-   permission code
-   policy override
-   secret reference
-   resource-scope override

Every call runs the full validation and authorization lifecycle in
`mcp-integration.md`.

------------------------------------------------------------------------

## 8. Input validation and API security

All control-plane request models must enforce:

-   Maximum request body size.
-   Strict UUID parsing.
-   Bounded strings and collection sizes.
-   Enum validation.
-   Timezone-aware timestamps.
-   Strict JSON schema for nested configuration.
-   Rejection of unknown fields for security-sensitive payloads.
-   No arbitrary code, SQL, shell, or URL callback fields.
-   Safe normalization of names and identifiers.
-   Duplicate and lifecycle conflict detection.

For every route:

1.  Authenticate caller.
2.  Resolve tenant context from verified identity and membership.
3.  Authorize the requested administrative action.
4.  Load resource with tenant-scoped query.
5.  Validate lifecycle and concurrency preconditions.
6.  Apply mutation in a transaction.
7.  Write audit event in the same transaction where feasible.
8.  Return a sanitized response.

Where a mutation requires an audit event, the mutation must not commit
if the audit write fails. Use an outbox pattern if audit delivery to an
external immutable store is asynchronous; the transactional database
record remains the durable source for the event.

------------------------------------------------------------------------

## 9. Idempotency and concurrency

### 9.1 Idempotency

Use idempotency keys for operations such as:

-   agent creation
-   credential issuance
-   upstream server creation
-   tool registration/approval
-   role assignment where duplicate requests are likely

Store the key scoped to tenant, route, and authenticated administrator,
together with a request-body digest and resulting resource/response
reference. Reusing the same key with a different body must return
`409 Conflict`. Do not store plaintext credential responses for replay;
credential issuance retries must not reveal an already-issued secret
again.

### 9.2 Optimistic concurrency

Use ETags or explicit version numbers for mutable configuration. Require
`If-Match` for updates where lost updates could weaken security,
especially:

-   role permission sets
-   tool schemas and permission mappings
-   policy versions/activation
-   upstream server configuration

Return `412 Precondition Failed` when the supplied version is stale.

------------------------------------------------------------------------

## 10. Rate limits and abuse controls

Phase 1 should include conservative limits for:

-   authentication failures per source and credential
-   agent registration and credential issuance
-   tool discovery
-   policy and role mutation
-   audit search
-   concurrent MCP tool calls
-   request body size and tool response size

Apply limits by tenant, principal, endpoint, and global capacity as
appropriate. Do not use a user-supplied tenant ID as the rate-limit
identity. Return `429` with a bounded retry hint where safe.

------------------------------------------------------------------------

## 11. OpenAPI and implementation requirements

The REST control-plane API must be documented through FastAPI-generated
OpenAPI, with:

-   request and response schemas
-   authentication schemes
-   status codes
-   error models
-   pagination parameters
-   examples that contain no real secrets
-   operation IDs that remain stable
-   tags by resource domain

Do not expose internal database models directly as public API response
schemas. Use explicit Pydantic request/response models and service-layer
mapping.

Suggested route modules:

``` text
app/
  api/
    v1/
      router.py
      dependencies.py
      organizations.py
      agents.py
      credentials.py
      roles.py
      permissions.py
      upstream_servers.py
      tools.py
      policies.py
      audit.py
    health.py
  schemas/
    common.py
    organizations.py
    agents.py
    credentials.py
    roles.py
    upstream_servers.py
    tools.py
    policies.py
    audit.py
```

Keep business logic in service modules, not route functions. Route
handlers should authenticate, validate, call a service, and serialize
the result.

------------------------------------------------------------------------

## 12. Phase 1 API acceptance criteria

The API is ready when:

1.  All control-plane endpoints require authenticated administrator
    identity.
2.  Tenant context is derived from validated membership, never trusted
    from request bodies.
3.  Every administrative mutation checks the role matrix and writes an
    audit event.
4.  Arbitrary agent registration works without category-specific code.
5.  Credential secrets are returned once and never logged or
    retrievable.
6.  Credential rotation and revocation are bounded, auditable, and
    tested.
7.  Role and direct grant APIs cannot create unknown permissions or
    unsupported scopes.
8.  Tool approval requires an approved tenant-owned upstream server and
    explicit permission/resource mapping.
9.  Upstream endpoint registration is protected against SSRF and secret
    leakage.
10. Policy versions are validated and immutable after creation.
11. Audit queries are tenant-scoped and paginated.
12. Idempotency and optimistic concurrency prevent unsafe
    duplicate/stale mutations.
13. MCP data-plane calls remain governed by the separate invocation
    authorization lifecycle.
14. OpenAPI accurately documents the public control-plane contract.
15. Integration tests cover unauthorized, cross-tenant, malformed,
    replayed, stale, and dependency-failure requests.

------------------------------------------------------------------------

## 13. Decisions to finalize

Before implementation, finalize these decisions in ADRs or the
requirements document:

-   Administrator identity provider and exact OIDC claims mapping.
-   Machine authentication grant/profile, token issuer, audience, and
    signing-key rotation.
-   Whether the initial deployment uses opaque machine secrets,
    asymmetric credentials, or both.
-   Tenant context selection mechanism for multi-organization
    administrators.
-   Idempotency record storage and expiry.
-   ETag/version strategy.
-   Exact rate limits and request/response size ceilings.
-   Audit query retention and export behavior.
-   Which operations require owner-only approval or a second approver.

Security-sensitive ambiguity must resolve to the more restrictive
behavior.

------------------------------------------------------------------------

## 14. Next document

The next document is **`requirements.md`**, consolidating functional
requirements, non-functional requirements, actors, user journeys, scope
boundaries, assumptions, and measurable Phase 1 acceptance criteria into
a single implementation baseline.
