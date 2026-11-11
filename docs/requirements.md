# AI Agent Security Gateway --- Product and Engineering Requirements

**Document:** `requirements.md`\
**Version:** 1.0\
**Status:** Phase 1 requirements baseline\
**Last updated:** 10 November 2026\
**Depends on:** `architecture.md`, `security-model.md`,
`database-schema.md`, `mcp-integration.md`, `api-specification.md`

------------------------------------------------------------------------

## 1. Purpose

This document consolidates the product and engineering requirements for
the AI Agent Security Gateway (ASG). It defines the intended users,
product outcomes, scope, functional requirements, non-functional
requirements, constraints, and measurable Phase 1 acceptance criteria.

This document is the baseline for implementation planning and test
design. Where a conflict exists, security requirements in
`security-model.md` take precedence over convenience or usability
requirements.

## 2. Product vision

ASG is a framework-independent security and governance gateway that
mediates AI agent access to tools, APIs, and data sources.

It provides a centralized enforcement layer between AI applications and
the capabilities they use. It gives organizations a way to register
agents, establish machine identities, govern tool access, enforce least
privilege, apply deterministic policies, and audit agent actions.

ASG is not itself an agent framework, model runtime, or replacement for
MCP. It is an independent security boundary that can be used by agents
built with different frameworks or custom runtimes.

### 2.1 Core value proposition

-   One central point to authenticate and govern agent tool access.
-   Consistent authorization across frameworks and agent
    implementations.
-   Fine-grained permissions constrained by resource scope.
-   Independent authorization for every tool invocation.
-   Centralized auditability and administrative control.
-   A modular architecture that can add additional integration protocols
    over time.

### 2.2 Product positioning

The initial integration is MCP-first. The long-term gateway remains
protocol-extensible and framework-independent.

HR, Finance, DevOps, customer support, and similar agents are
demonstration workloads---not hardcoded product categories or
restrictions. A customer must be able to register arbitrary agent
identities and connect them to approved tools, subject to deployment
quotas and administrative policy.

------------------------------------------------------------------------

## 3. Goals and measurable outcomes

### 3.1 Phase 1 goals

1.  Establish a working gateway service with a clear control plane and
    data plane.
2.  Register arbitrary agents with unique gateway-managed identities.
3.  Authenticate registered agents before MCP access.
4.  Connect the gateway to administrator-approved upstream MCP servers.
5.  Expose approved tools through the gateway's MCP server interface.
6.  Apply deterministic, resource-aware authorization on every
    invocation.
7.  Deny unauthorized, ambiguous, cross-tenant, and invalid requests by
    default.
8.  Record security decisions and execution outcomes in correlated audit
    events.
9.  Provide an administrative REST API for identity, permission, and
    tool configuration.
10. Deliver repeatable local deployment and automated tests.

### 3.2 Phase 1 success measures

  -----------------------------------------------------------------------
  Measure                             Target
  ----------------------------------- -----------------------------------
  Agent identity                      Every active agent has a unique
                                      gateway-generated UUID

  Framework independence              At least one arbitrary non-demo
                                      agent can register and use the same
                                      gateway flow

  Authentication                      All protected MCP calls require a
                                      verified machine principal

  Authorization                       Every tool call is independently
                                      authorized

  Tenant isolation                    Cross-tenant access tests all fail
                                      closed

  Default deny                        Missing or ambiguous grants never
                                      result in allow

  Audit                               Every protected invocation has a
                                      correlated authorization decision
                                      and execution outcome, except where
                                      execution never begins;
                                      pre-authentication failures are
                                      safely recorded where possible

  Audit failure behavior              Required authorization audit
                                      persistence failure prevents
                                      upstream execution

  Tool governance                     No caller can override upstream
                                      endpoint, permission requirement,
                                      or credential reference

  Reproducibility                     Clean local setup can be started
                                      using documented commands

  Test quality                        Critical security paths have
                                      automated integration tests
  -----------------------------------------------------------------------

Performance targets must be measured against a defined local/development
profile and documented before release; they must not be invented as
production guarantees without load testing.

------------------------------------------------------------------------

## 4. Actors and stakeholders

### 4.1 Tenant owner

Responsible for tenant setup, administrators, agent lifecycle,
credential lifecycle, role assignment, upstream integrations, tool
approval, and high-impact policy changes.

### 4.2 Tenant administrator

Manages agents, roles, credentials, tools, and policies within assigned
administrative authority. Cannot exceed owner/platform constraints.

### 4.3 Operator

Performs explicitly authorized operational actions such as connection
tests or disabling a compromised agent. Cannot grant itself permissions
or modify protected authorization configuration unless separately
authorized.

### 4.4 Auditor

Reads permitted configuration and audit records. Has no mutation or
execution authority by virtue of auditor status.

### 4.5 Agent workload

A registered software identity representing an AI agent or agent
runtime. It authenticates to the gateway and requests access to approved
tools. It is not a human user and cannot self-register, self-authorize,
or change its own grants.

### 4.6 Platform operator

A trusted deployment/platform role responsible for service operation and
platform-global configuration. Platform authority is distinct from
tenant authority and must be narrowly controlled.

------------------------------------------------------------------------

## 5. User journeys

### 5.1 Tenant onboarding

1.  A tenant owner is authenticated through the configured administrator
    identity provider.
2.  The owner creates or is assigned an organization.
3.  The owner registers an agent with a descriptive name and optional
    metadata.
4.  The gateway creates a unique agent identity.
5.  The owner provisions a machine credential through a secure one-time
    display flow.
6.  The owner assigns the agent a role and/or explicit resource-scoped
    grants.
7.  The owner registers an approved upstream MCP server.
8.  The gateway validates the endpoint and discovers upstream tool
    proposals.
9.  The owner reviews and approves selected tools, schemas, permissions,
    and resource extraction rules.
10. The owner enables the agent and approved tools.

### 5.2 Agent tool invocation

1.  The agent connects to the gateway MCP endpoint.
2.  The gateway authenticates the machine identity.
3.  The agent requests the available tool catalogue.
4.  The gateway returns active tools the agent is potentially eligible
    to invoke.
5.  The agent submits a tool call.
6.  The gateway validates identity status, tool status, input schema,
    operation, and resource identity.
7.  The authorization engine evaluates active grants, resource scope,
    and deterministic policies.
8.  The gateway persists the authorization decision.
9.  If allowed, the gateway invokes the configured upstream MCP tool.
10. The gateway validates/minimizes the result and records the execution
    outcome.
11. The gateway returns the protocol-compliant result or sanitized
    error.

### 5.3 Credential compromise

1.  An authorized administrator revokes the compromised credential or
    disables the agent.
2.  The gateway rejects subsequent requests using that
    identity/credential within the documented revocation bound.
3.  The revocation event is audited.
4.  The owner may issue a replacement credential or register a
    replacement agent identity.
5.  The old credential is never recoverable.

### 5.4 Unauthorized access attempt

1.  An agent attempts to invoke an unknown, unlisted, disabled,
    cross-tenant, or out-of-scope tool/resource.
2.  The gateway independently evaluates the request.
3.  The request is denied before upstream execution.
4.  A safe, correlated audit event is persisted.
5.  The caller receives a sanitized error without internal authorization
    details.

------------------------------------------------------------------------

## 6. Scope boundaries

### 6.1 Phase 1 --- Must have

-   Modular monolith backend.
-   Python and FastAPI.
-   PostgreSQL with SQLAlchemy 2.x and Alembic.
-   MCP Streamable HTTP integration.
-   Agent registry and machine identity.
-   Credential provisioning, rotation, revocation, and status checks.
-   Tenant-aware data model and application-level tenant scoping.
-   RBAC with resource-scoped authorization.
-   Explicit deny precedence and default deny.
-   Administrator-approved upstream MCP servers and tools.
-   Tool schema validation.
-   Gateway-owned operation-to-permission mapping.
-   Per-invocation authorization.
-   Basic deterministic policy evaluation and enforcement hooks.
-   Structured, correlated, append-only audit records.
-   Safe error handling and bounded upstream calls.
-   Control-plane REST API and OpenAPI.
-   Docker Compose local development environment.
-   Automated unit, integration, and security tests.
-   Architecture, security, API, setup, and operations documentation.

### 6.2 Phase 1 --- Should have

-   Basic administrator UI or a usable API-first administration
    workflow.
-   Basic health/readiness endpoints and structured logs.
-   Simple agent/tool/audit views if UI is implemented.
-   Basic rate limits and bounded concurrency.
-   Basic deterministic secret redaction in logs and responses.
-   Tool and policy configuration version tracking.
-   Development seed data for demonstration agents and tools.

### 6.3 Phase 1 --- Not included

-   Full DLP and semantic sensitive-data detection.
-   Prompt-injection classifier or LLM-based threat detection.
-   Automated risk scoring beyond basic static risk classes.
-   Human approval workflows for high-risk actions.
-   Parent-child agent delegation.
-   Agent behavior analytics and anomaly detection.
-   Full enterprise dashboard and reporting.
-   Multi-region/high-availability deployment.
-   Kubernetes operator or complex service mesh integration.
-   Arbitrary shell execution or unrestricted SQL tools.
-   Unrestricted stdio process spawning.
-   Non-MCP protocol adapters.
-   Billing, metering, or commercial subscription management.

These are future roadmap capabilities and must not be introduced in a
way that weakens the Phase 1 security boundary.

------------------------------------------------------------------------

## 7. Functional requirements

Priority meanings:

-   **P0:** Required for Phase 1 acceptance.
-   **P1:** Important for a usable Phase 1 release; may follow core
    security flow.
-   **P2:** Future enhancement.

### 7.1 Organization and tenancy

  -----------------------------------------------------------------------
  ID                      Priority                Requirement
  ----------------------- ----------------------- -----------------------
  FR-ORG-001              P0                      The system shall
                                                  represent each customer
                                                  boundary as an
                                                  organization with a
                                                  unique ID.

  FR-ORG-002              P0                      The system shall derive
                                                  tenant context from
                                                  verified authentication
                                                  and membership records.

  FR-ORG-003              P0                      The system shall
                                                  prevent cross-tenant
                                                  access to agents,
                                                  credentials, roles,
                                                  tools, policies, and
                                                  audit data.

  FR-ORG-004              P0                      The system shall
                                                  support active and
                                                  suspended organization
                                                  states.

  FR-ORG-005              P1                      The system should
                                                  support administrators
                                                  belonging to multiple
                                                  organizations.
  -----------------------------------------------------------------------

### 7.2 Agent registry and identity

  -----------------------------------------------------------------------
  ID                      Priority                Requirement
  ----------------------- ----------------------- -----------------------
  FR-AGT-001              P0                      An authorized
                                                  administrator shall be
                                                  able to register an
                                                  arbitrary agent without
                                                  selecting a hardcoded
                                                  category.

  FR-AGT-002              P0                      The gateway shall
                                                  generate a unique
                                                  immutable agent UUID.

  FR-AGT-003              P0                      Each agent shall belong
                                                  to exactly one
                                                  organization.

  FR-AGT-004              P0                      Each agent shall have a
                                                  lifecycle status and
                                                  timestamps.

  FR-AGT-005              P0                      Disabled or revoked
                                                  agents shall not invoke
                                                  protected tools.

  FR-AGT-006              P0                      Agent display name,
                                                  framework, and metadata
                                                  shall not be treated as
                                                  identity proof or
                                                  authorization
                                                  authority.

  FR-AGT-007              P1                      The system should
                                                  expose agent metadata
                                                  and lifecycle history
                                                  to authorized
                                                  administrators.

  FR-AGT-008              P2                      The system may support
                                                  explicit parent-child
                                                  agent relationships
                                                  with constrained
                                                  delegated authority.
  -----------------------------------------------------------------------

### 7.3 Machine authentication and credentials

  -----------------------------------------------------------------------
  ID                      Priority                Requirement
  ----------------------- ----------------------- -----------------------
  FR-AUTH-001             P0                      Protected data-plane
                                                  requests shall require
                                                  machine authentication.

  FR-AUTH-002             P0                      The gateway shall
                                                  validate the configured
                                                  credential/token
                                                  profile, including
                                                  issuer/identity,
                                                  audience, expiry, and
                                                  applicable
                                                  cryptographic
                                                  validation.

  FR-AUTH-003             P0                      The gateway shall
                                                  resolve the agent and
                                                  tenant from verified
                                                  credential context, not
                                                  request-body fields.

  FR-AUTH-004             P0                      The system shall
                                                  support credential
                                                  revocation and expiry
                                                  checks.

  FR-AUTH-005             P0                      Plaintext machine
                                                  secrets shall never be
                                                  stored in the database
                                                  or logs.

  FR-AUTH-006             P0                      Newly issued opaque
                                                  secrets shall be
                                                  displayed only once.

  FR-AUTH-007             P1                      The system should
                                                  support controlled
                                                  credential rotation
                                                  with a bounded overlap
                                                  period.

  FR-AUTH-008             P0                      Authentication failures
                                                  shall not disclose
                                                  whether a credential,
                                                  agent, or tenant
                                                  exists.

  FR-AUTH-009             P1                      The system should
                                                  expose safe credential
                                                  metadata such as
                                                  fingerprint, status,
                                                  creation, expiry, and
                                                  last-used time.
  -----------------------------------------------------------------------

### 7.4 Authorization and permissions

  -----------------------------------------------------------------------
  ID                      Priority                Requirement
  ----------------------- ----------------------- -----------------------
  FR-AZ-001               P0                      The system shall use
                                                  default-deny
                                                  authorization.

  FR-AZ-002               P0                      Every tool invocation
                                                  shall be independently
                                                  authorized immediately
                                                  before execution.

  FR-AZ-003               P0                      Tool discovery
                                                  filtering shall not be
                                                  treated as
                                                  authorization
                                                  enforcement.

  FR-AZ-004               P0                      The system shall
                                                  support role-based
                                                  permission assignment.

  FR-AZ-005               P0                      Permissions shall be
                                                  action-oriented and
                                                  evaluated with resource
                                                  scope.

  FR-AZ-006               P0                      Explicit deny shall
                                                  override all applicable
                                                  allow grants.

  FR-AZ-007               P0                      Missing, expired,
                                                  unsupported, or
                                                  ambiguous grants/scopes
                                                  shall deny access.

  FR-AZ-008               P0                      Agents shall not create
                                                  or modify their own
                                                  permissions, roles, or
                                                  grants.

  FR-AZ-009               P0                      The gateway shall
                                                  derive required
                                                  permissions from
                                                  trusted tool
                                                  configuration.

  FR-AZ-010               P0                      The gateway shall
                                                  canonicalize resource
                                                  identity before scope
                                                  comparison.

  FR-AZ-011               P0                      Resource-scope matching
                                                  shall not rely on
                                                  unsafe string-prefix
                                                  checks.

  FR-AZ-012               P1                      The system should
                                                  support explicit direct
                                                  agent grants for
                                                  controlled exceptions.

  FR-AZ-013               P2                      The system may add ABAC
                                                  and contextual
                                                  attributes after the
                                                  Phase 1 authorization
                                                  core is stable.
  -----------------------------------------------------------------------

### 7.5 MCP integration and tool governance

  ------------------------------------------------------------------------
  ID                      Priority                Requirement
  ----------------------- ----------------------- ------------------------
  FR-MCP-001              P0                      The gateway shall expose
                                                  an MCP server endpoint
                                                  using the selected
                                                  Streamable HTTP
                                                  transport.

  FR-MCP-002              P0                      The gateway shall act as
                                                  an MCP client to
                                                  administrator-approved
                                                  upstream MCP servers.

  FR-MCP-003              P0                      The gateway shall expose
                                                  only approved, active
                                                  gateway-owned public
                                                  tool names.

  FR-MCP-004              P0                      Upstream tool discovery
                                                  shall produce proposals
                                                  and shall not
                                                  auto-enable tools.

  FR-MCP-005              P0                      The gateway shall
                                                  validate tool arguments
                                                  against an approved
                                                  schema.

  FR-MCP-006              P0                      The gateway shall map
                                                  public tool names to
                                                  configured upstream
                                                  servers and upstream
                                                  tool names.

  FR-MCP-007              P0                      The caller shall not
                                                  override upstream
                                                  endpoint, tool mapping,
                                                  credential reference,
                                                  permission mapping, or
                                                  resource scope.

  FR-MCP-008              P0                      The gateway shall
                                                  enforce endpoint/egress
                                                  restrictions to prevent
                                                  SSRF and unsafe upstream
                                                  access.

  FR-MCP-009              P0                      Upstream calls shall
                                                  have bounded timeouts
                                                  and response sizes.

  FR-MCP-010              P0                      Upstream credentials
                                                  shall be resolved
                                                  through a
                                                  gateway-controlled
                                                  secret provider.

  FR-MCP-011              P0                      Upstream errors shall be
                                                  sanitized before being
                                                  returned to the caller.

  FR-MCP-012              P1                      The system should track
                                                  approved tool schema
                                                  versions.

  FR-MCP-013              P2                      The system may add
                                                  additional transports
                                                  and non-MCP adapters in
                                                  later phases.
  ------------------------------------------------------------------------

### 7.6 Policy management

  -----------------------------------------------------------------------
  ID                      Priority                Requirement
  ----------------------- ----------------------- -----------------------
  FR-POL-001              P0                      The system shall
                                                  evaluate deterministic
                                                  gateway policies before
                                                  protected execution.

  FR-POL-002              P0                      Malformed, unsupported,
                                                  or unevaluable security
                                                  policies shall fail
                                                  closed.

  FR-POL-003              P0                      Agents shall not modify
                                                  policies.

  FR-POL-004              P1                      Administrators should
                                                  be able to create,
                                                  validate, activate,
                                                  disable, and version
                                                  policies.

  FR-POL-005              P2                      The system may support
                                                  policy simulation,
                                                  staged rollout, and
                                                  rollback.
  -----------------------------------------------------------------------

### 7.7 Audit and observability

  -----------------------------------------------------------------------
  ID                      Priority                Requirement
  ----------------------- ----------------------- -----------------------
  FR-AUD-001              P0                      Every protected tool
                                                  invocation shall have a
                                                  correlated
                                                  authorization decision
                                                  record.

  FR-AUD-002              P0                      Every attempted
                                                  upstream execution
                                                  shall have a correlated
                                                  execution outcome
                                                  record.

  FR-AUD-003              P0                      Audit events shall
                                                  identify tenant, agent,
                                                  tool/version, outcome,
                                                  timestamp, and safe
                                                  reason code where
                                                  available.

  FR-AUD-004              P0                      Audit records shall not
                                                  contain raw
                                                  credentials,
                                                  authorization headers,
                                                  private keys, or
                                                  unrestricted sensitive
                                                  arguments/results.

  FR-AUD-005              P0                      Normal runtime
                                                  application roles shall
                                                  not update or delete
                                                  audit records.

  FR-AUD-006              P0                      If required
                                                  authorization audit
                                                  persistence fails, the
                                                  gateway shall not
                                                  execute the upstream
                                                  operation.

  FR-AUD-007              P1                      Authorized
                                                  administrators and
                                                  auditors should be able
                                                  to query tenant-scoped
                                                  audit history.

  FR-AUD-008              P1                      The system should emit
                                                  structured logs,
                                                  metrics, and
                                                  correlation
                                                  identifiers.
  -----------------------------------------------------------------------

### 7.8 Control-plane API

  -----------------------------------------------------------------------
  ID                      Priority                Requirement
  ----------------------- ----------------------- -----------------------
  FR-API-001              P0                      Control-plane REST
                                                  endpoints shall require
                                                  administrator
                                                  authentication.

  FR-API-002              P0                      Every administrative
                                                  operation shall enforce
                                                  tenant membership and
                                                  role authorization.

  FR-API-003              P0                      Administrative
                                                  mutations shall be
                                                  audited.

  FR-API-004              P0                      API responses shall use
                                                  explicit schemas and
                                                  must not expose
                                                  internal ORM objects.

  FR-API-005              P0                      Security-sensitive
                                                  request fields shall be
                                                  strictly validated.

  FR-API-006              P1                      Creation/provisioning
                                                  endpoints should
                                                  support idempotency
                                                  keys.

  FR-API-007              P1                      Security-sensitive
                                                  updates should use
                                                  optimistic concurrency
                                                  controls.

  FR-API-008              P1                      The REST API should
                                                  publish OpenAPI
                                                  documentation.
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 8. Non-functional requirements

### 8.1 Security

-   NFR-SEC-001: Apply least privilege across agents, administrators,
    database roles, service identities, and upstream credentials.
-   NFR-SEC-002: Fail closed when identity, authorization, resource
    scope, policy, or required audit state cannot be established.
-   NFR-SEC-003: Protect secrets in transit and at rest using
    deployment-appropriate cryptography and secret management.
-   NFR-SEC-004: Use TLS for all production network paths.
-   NFR-SEC-005: Defend against cross-tenant access, SSRF, injection,
    malformed schemas, replay, credential theft, and resource
    exhaustion.
-   NFR-SEC-006: Keep authentication, authorization, policy evaluation,
    and execution as separate logical responsibilities.
-   NFR-SEC-007: Avoid trusting model-generated content, tool
    descriptions, agent metadata, or caller-supplied identity fields as
    security authority.
-   NFR-SEC-008: Apply safe logging and telemetry redaction.
-   NFR-SEC-009: Pin and scan runtime dependencies; review
    security-relevant MCP SDK updates.
-   NFR-SEC-010: Maintain a threat model and security regression suite.

### 8.2 Reliability and resilience

-   NFR-REL-001: Upstream failures must not crash the gateway process.
-   NFR-REL-002: Bound request, connection, execution, and response
    resource consumption.
-   NFR-REL-003: Database transactions must be short-lived and must not
    remain open during upstream tool execution.
-   NFR-REL-004: Required audit failure must prevent protected
    execution.
-   NFR-REL-005: Shutdown must close MCP sessions, clients, database
    pools, and background tasks cleanly.
-   NFR-REL-006: Startup/readiness checks must distinguish required
    dependencies from optional integrations.

### 8.3 Performance and scalability

-   NFR-PERF-001: Use asynchronous I/O for network-bound gateway
    operations where supported by the selected libraries.
-   NFR-PERF-002: Use connection pooling with bounded pool sizes and
    timeouts.
-   NFR-PERF-003: Avoid unbounded in-memory queues, sessions, and
    caches.
-   NFR-PERF-004: Add indexes based on representative query plans.
-   NFR-PERF-005: Establish baseline latency and throughput through
    repeatable load tests before publishing numeric performance claims.
-   NFR-PERF-006: Keep authorization checks efficient without allowing
    stale cached grants to bypass revocation requirements.

### 8.4 Maintainability and extensibility

-   NFR-MAINT-001: Implement a modular monolith with explicit module
    boundaries.
-   NFR-MAINT-002: Keep the core authorization engine independent of MCP
    transport handlers.
-   NFR-MAINT-003: Keep the gateway independent of agent frameworks and
    model providers.
-   NFR-MAINT-004: Use type hints, structured validation, linting,
    formatting, and static checks.
-   NFR-MAINT-005: Use Alembic migrations for all production schema
    changes.
-   NFR-MAINT-006: Maintain automated tests for core security
    invariants.
-   NFR-MAINT-007: Document architecture decisions and breaking changes.

### 8.5 Usability and operations

-   NFR-OPS-001: Provide a documented local setup with pinned
    dependencies.
-   NFR-OPS-002: Provide health/readiness endpoints without exposing
    sensitive information.
-   NFR-OPS-003: Provide structured logs with correlation IDs.
-   NFR-OPS-004: Provide example agent clients and seed configuration
    for demonstrations.
-   NFR-OPS-005: Provide documented backup, restore, migration, and
    credential rotation procedures appropriate to the initial
    deployment.

------------------------------------------------------------------------

## 9. Architecture and technology constraints

The Phase 1 implementation baseline is:

  -----------------------------------------------------------------------
  Layer                               Technology/approach
  ----------------------------------- -----------------------------------
  Language                            Python

  HTTP API                            FastAPI

  MCP                                 Maintained Python MCP SDK, pinned
                                      version

  Database                            PostgreSQL

  ORM                                 SQLAlchemy 2.x

  Migrations                          Alembic

  Validation                          Pydantic and supported JSON Schema
                                      validator

  Cache/limits                        Optional Redis; PostgreSQL remains
                                      source of truth

  Packaging/runtime                   Docker and Docker Compose for local
                                      development

  Testing                             Pytest, async integration tests,
                                      security/adversarial tests

  Demo agents                         Any convenient framework; LangGraph
                                      is optional and not a gateway
                                      dependency

  Frontend                            Deferred; if built, React/Next.js
                                      with TypeScript
  -----------------------------------------------------------------------

No Go dependency is required. The gateway must not require a particular
agent framework.

------------------------------------------------------------------------

## 10. Security invariants

The following invariants are release-blocking:

1.  An agent's identity comes from verified machine authentication, not
    its display name or request body.
2.  An agent cannot access another tenant's data or configuration.
3.  Tool discovery does not grant permission.
4.  Every invocation is independently authorized.
5.  Missing permission means deny.
6.  Explicit deny overrides allow.
7.  Resource scope is mandatory wherever an operation targets a
    protected resource.
8.  The gateway---not the agent---selects the upstream endpoint and tool
    mapping.
9.  The gateway---not the agent---selects the required permission and
    policy.
10. The gateway never blindly forwards inbound bearer credentials
    upstream.
11. Required authorization audit persistence happens before protected
    execution.
12. Secrets never appear in logs, audit records, or ordinary API reads.
13. Disabled/revoked organizations, agents, and credentials cannot
    execute protected operations.
14. Unknown or unsupported policy/scope semantics fail closed.
15. No model-generated output can directly grant or expand authority.

Any implementation change that violates an invariant requires explicit
security review and a versioned decision record; it must not be treated
as a routine feature change.

------------------------------------------------------------------------

## 11. Phase 1 release gates

Phase 1 is not complete merely because an MCP client can call an
upstream tool. The following release gates must all pass.

### Gate A --- Identity

-   Arbitrary agent registration succeeds.
-   Each agent receives a unique gateway identity.
-   Credentials can be provisioned, verified, rotated, and revoked.
-   Invalid, expired, disabled, or revoked identities are rejected.

### Gate B --- Authorization

-   Role assignments and resource scopes work.
-   Tool operations map to gateway-defined permissions.
-   Allow, deny, expiry, and default-deny behavior are tested.
-   Cross-tenant and ambiguous-resource tests deny.

### Gate C --- MCP mediation

-   Gateway operates as MCP server and upstream MCP client.
-   Only approved tools are exposed.
-   Every call validates schema and authorization.
-   Caller overrides cannot redirect execution.

### Gate D --- Audit and failure safety

-   Authorization decision is persisted before execution.
-   Execution outcome is recorded.
-   Audit persistence failure prevents execution.
-   Sensitive fields are redacted or omitted.

### Gate E --- Operational quality

-   Clean local setup works from documentation.
-   Database migrations apply from an empty database.
-   Unit, integration, and security suites pass.
-   Logs, health endpoints, and shutdown behavior are verified.
-   No critical or high-severity unresolved security finding remains in
    the Phase 1 test scope.

------------------------------------------------------------------------

## 12. Risks and assumptions

### 12.1 Assumptions

-   The first deployment is a controlled development/pilot environment.
-   PostgreSQL is available as the authoritative store.
-   Upstream MCP servers are operated by the customer or explicitly
    trusted providers.
-   Tenant administrators can authenticate through an external identity
    provider, or a development-only adapter will be used locally.
-   The first release prioritizes correctness and security invariants
    over broad protocol coverage or high availability.

### 12.2 Risks

  -----------------------------------------------------------------------
  Risk                    Impact                  Mitigation
  ----------------------- ----------------------- -----------------------
  MCP SDK/spec evolution  Compatibility or        Pin versions, add
                          security regressions    interoperability tests,
                                                  review upgrades

  Incorrect resource      Unauthorized data       Gateway-owned versioned
  extraction              access                  rules,
                                                  canonicalization, fail
                                                  closed

  Stale authorization     Revoked access remains  Avoid caching initially
  cache                   usable                  or define strict
                                                  invalidation and
                                                  revocation bounds

  Unsafe upstream URL     SSRF or internal        Egress policy, DNS/IP
  handling                network access          checks, redirect
                                                  restrictions

  Overly broad role       Excessive access        Mandatory resource
  permissions                                     scopes and deny
                                                  precedence

  Audit store unavailable Untraceable execution   Fail closed before
                                                  execution

  Tool schema drift       Validation mismatch     Approval workflow and
                                                  immutable versions

  Credential leakage      Agent impersonation or  One-time display,
                          upstream compromise     secret provider,
                                                  redaction, rotation

  Scope creep             Delayed delivery        Enforce Phase 1
                                                  boundaries and defer
                                                  advanced analytics/DLP
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 13. Definition of done

A Phase 1 feature is complete only when:

-   Its requirements and acceptance criteria are mapped to
    implementation.
-   Its API/schema behavior is documented where applicable.
-   Authorization and tenant boundaries are tested.
-   Failure behavior is defined and tested.
-   Audit behavior is implemented for security-relevant actions.
-   Logs and errors are sanitized.
-   Migrations and configuration changes are reproducible.
-   Tests pass in CI/local documented commands.
-   No unrelated existing behavior or public interface is silently
    renamed or removed.
-   Documentation is updated to reflect actual implementation.

------------------------------------------------------------------------

## 14. Traceability and next step

The Phase 1 implementation should map each `FR-*` and `NFR-*` identifier
to:

-   one or more modules/classes/routes,
-   one or more automated tests,
-   and a release gate.

The next document is **`phase-1-test-plan.md`**, which will convert the
requirements and security invariants into concrete test scenarios,
fixtures, test layers, adversarial cases, and release criteria.

After the test plan is approved, the design-document preparation phase
is complete and implementation can begin in small, verifiable
increments.
