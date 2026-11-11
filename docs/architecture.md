# AI Agent Security Gateway --- System Architecture

**Version:** 1.0\
**Status:** Phase 1 architecture baseline\
**Last updated:** 10 November 2026

## 1. Purpose and product principles

The AI Agent Security Gateway (ASG) is a universal,
framework-independent security and governance layer between AI agents
and the tools, APIs, databases, and services they use. It is not limited
to HR, Finance, DevOps, or any predefined agent category. Organizations
may register arbitrary agents; practical capacity depends on deployment
resources and configured quotas.

Core principles:

1.  Every agent must be registered and authenticated; no agent is
    trusted by default.
2.  Every protected tool invocation is independently authorized
    immediately before execution.
3.  Enforce least privilege at tool-operation and resource level.
4.  Keep the gateway independent of agent frameworks such as LangGraph
    or CrewAI.
5.  Use MCP as the first integration standard; add other adapters later.
6.  Enforce tenant isolation across agents, tools, policies, and
    records.
7.  LLMs may provide risk signals in later phases, but cannot grant
    permissions or override policy decisions.
8.  Record security decisions and execution outcomes without logging
    secrets or unnecessary sensitive payloads.
9.  Fail closed for protected operations when required security
    decisions cannot be made.
10. Begin as a modular monolith; do not introduce microservices
    prematurely.

## 2. Scope

### Phase 1 scope

-   Organization and agent registration.
-   Unique agent identities and credential lifecycle.
-   Tool registry and approved upstream configuration.
-   MCP-facing gateway interface and upstream MCP clients.
-   Tool discovery filtering.
-   Per-request authentication and authorization.
-   Tool-operation and resource-scope enforcement.
-   Argument validation and controlled tool execution.
-   Audit events and tenant-aware persistence.

### Deferred features

Prompt-injection detection, DLP, risk scoring, human approvals,
behavioural analytics, advanced dashboard, parent-child agent
delegation, multi-region high availability, and broad non-MCP
integrations are later-phase features. Phase 1 should leave clean
extension points without implementing speculative abstractions.

HR, Finance, and DevOps are demonstration configurations only. They must
not be special-cased in authorization code.

## 3. System context

``` text
+--------------------- ORGANIZATION ---------------------+
|                                                       |
|  AI Application / MCP Host                            |
|       | MCP Client                                    |
+-------|-----------------------------------------------+
        v
+-------------------------------------------------------+
|              AI AGENT SECURITY GATEWAY                |
| Identity | Authorization | Policies | Tool Registry  |
| Validation | Execution | Audit | Tenant Context      |
+-------------------------------+-----------------------+
                                |
                       Approved connections
                                |
                  +-------------+-------------+
                  |             |             |
               MCP Server    MCP Server   Tool Adapter
                (GitHub)     (Database)   (Internal API)
```

The AI application is the MCP host and connects to the gateway through
an MCP client. The gateway exposes a governed MCP server interface and
uses upstream MCP clients to connect to approved MCP servers.

Tool discovery filtering is not an authorization boundary. A client can
attempt to invoke a tool it was not shown. Every invocation must
independently authenticate, authorize, validate, and pass policy checks.

## 4. Logical components

### 4.1 Gateway API and protocol boundary

-   Accept supported MCP transport connections.
-   Parse and validate protocol messages.
-   Apply request-size and connection limits.
-   Establish a correlation ID.
-   Bind each request to an authenticated principal.
-   Reject malformed messages and unsupported protocol versions.
-   Never trust an `agent_id` supplied in a request body as proof of
    identity.

Initial remote transport target: MCP Streamable HTTP. A later adapter
may support local stdio-based upstream servers; stdio must not become an
arbitrary remote execution mechanism.

### 4.2 Agent Registry

Maintains agent identity, organization, owner, metadata, status,
credential references, and lifecycle. Supports registration,
disablement, revocation, and permission/configuration changes. Store
credential hashes or secure secret references, never plaintext secrets.

Agent framework/runtime metadata is optional and must not determine
authorization unless an explicit future policy requires it.

### 4.3 Identity Management

Authenticates requests and validates token signature, issuer, audience,
expiry, and relevant claims. Resolves the agent and organization from
trusted credentials. Rejects unknown, disabled, expired, or revoked
identities. Supports credential rotation and revocation.

Use standards-based OAuth 2.0-compatible machine authentication where
appropriate; do not invent a custom token protocol. The precise grant
and provisioning flow belongs in `security-model.md`.

### 4.4 Tool Registry

Stores approved tool definitions, names, descriptions, input schemas,
upstream server references, and operational metadata. Tools may be
organization-scoped or explicitly shared. Tool names must be unambiguous
if multiple upstream servers expose the same name. Agents cannot
register or modify privileged tools.

### 4.5 Authorization Engine

Evaluates whether an authenticated agent may perform a requested action
against a particular resource. Inputs include organization, agent, role,
permission, tool, operation, resource scope, and relevant context.
Returns a structured allow/deny decision and reason code. Defaults to
deny when permission is absent or ambiguous.

Phase 1 supports basic RBAC plus resource-scoped checks. Direct agent
grants may be supported for explicit exceptions. ABAC can follow.

### 4.6 Policy Evaluation

Applies deterministic organization and platform policies, including
tool, operation, resource, destination, and environment constraints.
Explicit deny rules cannot be overridden by less-specific allows.
Decisions must be explainable. Implement in-process initially behind a
clear interface; a separate policy service is unnecessary for the MVP.

### 4.7 Execution Engine and upstream clients

Routes approved calls to configured upstream servers, validates
arguments, applies timeouts and concurrency limits, validates responses,
and returns permitted results. Do not automatically retry non-idempotent
operations unless the tool contract defines safe idempotency. Do not
expose arbitrary shell execution or unrestricted SQL in the first
demonstration.

### 4.8 Audit and observability

Record authentication failures, authorization decisions, tool invocation
attempts, execution outcomes, and administrative changes. Include
tenant, agent, tool, operation, policy version, correlation ID,
timestamp, and reason code where available. Never log access tokens,
passwords, private keys, or unnecessary raw sensitive payloads.

Audit records should be append-only for ordinary application roles.
Under the Phase 1 baseline, protected operations fail closed if required
audit persistence is unavailable.

## 5. Request lifecycle

``` text
MCP tool-call request
        |
Parse and validate protocol
        |
Authenticate caller; resolve tenant
        |
Confirm agent is active
        |
Resolve tool from trusted registry
        |
Validate arguments and schema
        |
Check permission and resource scope
        |
Evaluate organization/platform policy
        |
   +----+-----+
   |          |
 DENY        ALLOW
   |          |
Record       Record request
denial       and execute upstream
   |          |
Return       Validate result
error        and record outcome
              |
          Return response
```

Required enforcement properties:

-   Tenant context comes from authenticated identity and trusted
    server-side records.
-   Tool lookup is scoped to the caller's organization and permitted
    shared tools.
-   Resource identifiers in arguments are checked against the agent's
    scope.
-   Authorization runs for every invocation, even if the tool was
    previously discovered.
-   Upstream credentials remain with the gateway and are never returned
    to agents.
-   Denied requests never reach the upstream tool.
-   Errors do not reveal secrets or sensitive infrastructure details.
-   Audit events correlate the decision and execution outcome.

## 6. Agent onboarding and lifecycle

Registration is an authenticated administrative operation:

1.  Validate organization and owner.
2.  Create unique agent identity.
3.  Assign roles, permissions, and resource scopes.
4.  Provision authentication credentials.
5.  Activate the agent.

Initial states: `pending`, `active`, `disabled`, and `revoked`. State
transitions are audited. A change or revocation must take effect at the
gateway without rebuilding the agent.

The gateway does not need to understand whether an agent is an HR,
Finance, or DevOps agent. Such labels are metadata or
administrator-assigned roles. Enforcement uses authenticated identity
and trusted permissions, not self-description.

## 7. Permission model

Conceptual relationship:

``` text
Organization
   |
  Agent
   +---- Role(s) ---- Permission(s)
   |
   +---- Explicit direct grants
                 |
          Resource scopes
                 |
          Policy evaluation
                 |
              Decision
```

A permission should represent:

-   **Subject:** agent or role.
-   **Action:** read, write, delete, execute, send, etc.
-   **Resource:** tool, data type, or resource.
-   **Scope:** tenant, department, project, repository, environment, or
    record set.
-   **Context:** optional workflow or environment conditions.

Illustrative grant:

``` json
{
  "agent_id": "agent_001",
  "resource": "database.finance_records",
  "actions": ["read"],
  "scope": {"department": "finance"}
}
```

Decision rules:

1.  Default deny.
2.  Explicit deny takes precedence.
3.  Broad tool access does not override a narrower resource restriction.
4.  Agents cannot choose or expand their own permissions.
5.  Permissions are resolved from trusted gateway state.
6.  Changes and revocations are audited.
7.  Cross-tenant access is denied unless an explicitly designed sharing
    mechanism exists.

## 8. MCP integration

### Roles

-   Enterprise AI application: MCP host.
-   Application: MCP client connecting to the gateway.
-   Gateway: governed MCP server to the application.
-   Gateway: MCP client connecting to approved upstream MCP servers.

### Tool discovery

Authenticate the client, resolve agent and tenant, retrieve approved
tools, filter by current permissions and policy, and return allowed
definitions. Discovery filtering is not a substitute for invocation-time
authorization.

### Invocation

Authenticate; resolve tool from registry; validate arguments; evaluate
permissions and resource scope; evaluate policy; execute only if
allowed; validate and audit result; return response.

### Upstream trust

Only administrator-approved upstream servers may be configured. Never
accept arbitrary upstream URLs from an agent. This reduces SSRF and
untrusted-server risks. Store upstream credentials securely and scope
them narrowly. Do not blindly forward the agent's bearer token to an
upstream server. Follow MCP and OAuth token-audience requirements.

Use the current official MCP specification as implementation authority,
pin/test supported protocol versions, and do not assume protocol
authentication alone provides application-level authorization.

## 9. Multi-tenancy

Every organization-owned entity has an `organization_id` or equivalent
tenant key.

-   Derive tenant context from authenticated identity, not request
    payload.
-   Scope every database query and mutation to the tenant.
-   Enforce tenant scope in repository/service boundaries.
-   Consider PostgreSQL row-level security as defence in depth.
-   Prevent cross-tenant references between agents, tools, policies, and
    audit records.
-   Include tenant context in background jobs and cache keys.
-   Add negative cross-tenant tests.

Initial deployment can use a shared PostgreSQL database with
tenant-scoped rows. Separate databases or schemas can be considered for
customers requiring stronger isolation.

## 10. Data and deployment architecture

### PostgreSQL

Source of truth for organizations, agents, credential metadata, roles,
permissions, scopes, tool registry, policies, tool calls, and audit
events. Use SQLAlchemy and Alembic. Define transaction boundaries
explicitly.

### Redis

Optional in the first functional slice. Introduce for distributed rate
limits, short-lived state, concurrency coordination, or carefully
invalidated non-sensitive cache data. Redis is not the source of truth
for identity, permissions, or audit history.

### Secrets

Use environment-based secrets locally and a secrets manager in deployed
environments. Never commit secrets or expose them in API responses or
logs.

### Local deployment

``` text
Docker Compose
  ├── gateway-api
  ├── postgres
  └── redis (optional)
```

Keep the gateway stateless where practical, with durable state in
PostgreSQL. Manage upstream connections with explicit timeouts and
cleanup.

## 11. Failure handling

  Failure                                  Required behaviour
  ---------------------------------------- ----------------------------------------
  Invalid/expired credentials              Reject
  Agent disabled/revoked                   Reject
  Agent registry unavailable               Do not execute protected operation
  Authorization error                      Deny
  Policy evaluation error                  Deny
  Unknown/unapproved upstream              Do not connect
  Invalid tool arguments                   Reject before execution
  Upstream timeout                         Controlled error and recorded outcome
  Required audit persistence unavailable   Fail closed
  Redis unavailable                        Do not bypass required security checks
  Malformed MCP message                    Reject without execution

Retries must be bounded. Do not retry non-idempotent calls without a
safe idempotency contract. Use correlation and idempotency keys where
appropriate to reduce duplicate execution.

## 12. Security boundaries and threat assumptions

Trust boundaries:

1.  Agent to gateway: all requests, declared identities, names, and
    arguments are untrusted until authenticated and validated.
2.  Gateway to upstream: connect only to approved servers; protect
    credentials and validate responses.
3.  Tenant to tenant: data is isolated.
4.  Administrator to control plane: administrative actions require
    authentication, authorization, and audit.
5.  Tool output to agent: upstream output is untrusted content.

Threats to address include forged/replayed credentials, unauthorized
invocation, resource-scope escalation, cross-tenant access, malicious
arguments, unapproved upstream endpoints, credential leakage, audit
tampering, denial of service, and confused-deputy behaviour.

Phase 1 is a foundational enforcement gateway, not a complete defence
against all prompt injection or model manipulation. Advanced content
inspection, DLP, behaviour analytics, and approval workflows are later
phases. Communicate these limitations honestly.

## 13. Proposed code organization

``` text
backend/
  app/
    main.py
    api/
      admin/
      health.py
    gateway/
      protocol/
      middleware/
      request_context.py
      dispatcher.py
    identity/
      authentication.py
      agent_registry.py
      credentials.py
    authorization/
      engine.py
      permissions.py
      resource_scopes.py
    policies/
      evaluator.py
      models.py
    tools/
      registry.py
      schemas.py
      adapters/
        mcp_client.py
    execution/
      executor.py
      timeouts.py
    audit/
      events.py
      writer.py
    database/
      models/
      repositories/
      session.py
      migrations/
    core/
      config.py
      errors.py
      logging.py
  tests/
    unit/
    integration/
    security/
```

Dependency direction:

-   API/protocol layers call application services.
-   Application services coordinate identity, authorization, policy,
    execution, and audit.
-   Domain modules do not depend on FastAPI request objects.
-   Authorization does not depend on the LLM or frontend.
-   Tool adapters implement a stable internal interface.
-   Database access is behind repositories or explicit persistence
    services.
-   Avoid circular imports and cross-module access to private internals.

## 14. Audit event model

Each request carries a correlation ID through authentication, policy
evaluation, upstream execution, and audit writing.

Minimum event fields: event ID, timestamp, organization ID, agent ID,
request/correlation ID, tool and operation, safe resource reference,
allow/deny decision, reason code, policy/version reference, execution
status/duration, and upstream server identifier where safe.

Do not log access tokens, passwords, private keys, or unrestricted raw
payloads. Redact or omit sensitive arguments. Define retention and
access controls.

## 15. Phase 1 build boundary and acceptance criteria

Build:

1.  FastAPI application and configuration.
2.  PostgreSQL schema and migrations.
3.  Organization and agent registration.
4.  Agent authentication and revocation.
5.  Tool registry.
6.  MCP gateway and approved upstream MCP client.
7.  Tool discovery filtering.
8.  Per-invocation authorization.
9.  Basic RBAC and resource-scope checks.
10. Argument schema validation.
11. Controlled tool execution.
12. Audit events and structured logs.
13. Unit, integration, and security tests.
14. Docker Compose development environment.

Keep out of the critical path: full dashboard, LLM risk scoring,
advanced prompt classifier, full DLP, human approval, behavioural
anomaly detection, parent-child delegation, and microservice
decomposition.

### Demonstration agents

  -----------------------------------------------------------------------
  Agent                   Allowed example         Denied example
  ----------------------- ----------------------- -----------------------
  HR                      Read scoped employee    Read finance records
                          records                 

  Finance                 Read scoped finance     Read employee records
                          records                 

  DevOps                  Invoke approved         Access HR/finance data
                          infrastructure status   
                          tool                    
  -----------------------------------------------------------------------

Add a fourth arbitrary agent in tests to prove the system is not
hardcoded to these examples.

### Acceptance criteria

-   An administrator can register an organization and multiple agents.
-   Each agent has unique identity and independently managed
    permissions.
-   Valid active agents authenticate; invalid, expired, disabled, and
    revoked credentials fail.
-   Agents discover only tools exposed by policy.
-   Direct invocation of hidden/unauthorized tools is denied.
-   Authorized calls execute through configured upstreams.
-   Resource-scope violations and cross-tenant access are denied.
-   Malformed arguments are rejected before upstream execution.
-   Allow/deny decisions and execution outcomes have correlated audit
    records.
-   No upstream call occurs after a deny decision.
-   A new agent type can be registered without gateway code changes.

## 16. Decisions and companion specifications

Established decisions:

  Area                Baseline
  ------------------- --------------------------------------------------------
  Product             Universal gateway for arbitrary registered agents
  Examples            HR/Finance/DevOps are test configurations only
  Gateway             Framework-independent
  First integration   MCP
  Demo framework      LangGraph optional; not a gateway dependency
  Backend             Python and FastAPI
  Database            PostgreSQL
  Cache               Redis only where needed
  Architecture        Modular monolith
  Authorization       Basic RBAC plus resource-scoped checks; ABAC later
  Enforcement         Every invocation independently checked
  Default             Deny
  Tenancy             Shared database with enforced tenant scoping initially
  Delegation          Later phase, strict privilege ceiling

Companion documents to finalize before coding the affected modules:

-   `security-model.md`: token profile, provisioning, permission
    semantics, precedence, revocation, administrator authorization.
-   `database-schema.md`: tables, columns, constraints, indexes,
    relationships, tenant enforcement, ER diagram.
-   `mcp-integration.md`: supported MCP version, transport, auth,
    namespacing, sessions, upstream trust, error mapping.
-   `api-specification.md`: administrative endpoints, schemas, status
    codes, versioning.
-   `requirements.md`: prioritized Phase 1 functional and non-functional
    requirements.
-   `phase-1-test-plan.md`: unit, integration, protocol, adversarial,
    and acceptance tests.

Do not code against undefined permission precedence or assumed MCP
security behaviour. Resolve those details in the relevant companion
specification.

## 17. Recommended implementation sequence

1.  Create repository, linting, type checking, tests, configuration, and
    Docker Compose.
2.  Implement PostgreSQL models and migrations.
3.  Implement organization/agent registration, lifecycle, and
    authentication.
4.  Implement authorization and resource-scope checks independently of
    MCP.
5.  Implement tool registry and safe adapter interface.
6.  Implement MCP-facing gateway and approved upstream client.
7.  Connect every invocation to authentication, authorization, policy,
    execution, and audit.
8.  Add demonstration agents and an arbitrary fourth test agent.
9.  Complete security and integration tests before expanding scope.

**Phase 1 exit condition:** The gateway authenticates arbitrary
registered agents, exposes approved MCP tools, enforces per-invocation
resource-scoped permissions, prevents unauthorized upstream execution,
and produces reliable audit records.

## 18. Primary references

-   MCP specification: https://modelcontextprotocol.io/specification
-   MCP authorization guidance:
    https://modelcontextprotocol.io/specification/draft/basic/authorization
-   FastAPI: https://fastapi.tiangolo.com/
-   PostgreSQL: https://www.postgresql.org/docs/
-   SQLAlchemy: https://docs.sqlalchemy.org/
-   Alembic: https://alembic.sqlalchemy.org/
-   Redis: https://redis.io/docs/
-   OWASP GenAI Security Project: https://genai.owasp.org/

------------------------------------------------------------------------

**Status:** Phase 1 architecture baseline. Detailed authentication,
database, MCP, and API contracts are delegated to the companion
specifications above.
