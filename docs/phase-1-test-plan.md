# AI Agent Security Gateway --- Phase 1 Test Plan

**Document:** `phase-1-test-plan.md`\
**Version:** 1.0\
**Status:** Phase 1 verification baseline\
**Last updated:** 10 November 2026\
**Depends on:** `architecture.md`, `security-model.md`,
`database-schema.md`, `mcp-integration.md`, `api-specification.md`,
`requirements.md`

------------------------------------------------------------------------

## 1. Purpose

This document defines the test strategy and release verification plan
for Phase 1 of the AI Agent Security Gateway (ASG).

It translates the product requirements and security invariants into test
layers, test fixtures, concrete scenarios, adversarial cases, and
release gates. It is intended to guide implementation from the first
migration through the complete MCP-mediated execution path.

The central testing objective is to prove that the gateway enforces
security independently of agent framework behavior, tool discovery,
model prompts, or caller claims.

## 2. Test objectives

The Phase 1 test suite must demonstrate that:

1.  Only authenticated, active, registered agents can access protected
    data-plane operations.
2.  Tenant boundaries are enforced in application queries and database
    relationships.
3.  Every tool invocation is independently validated and authorized.
4.  Default deny and explicit-deny precedence are correctly implemented.
5.  Resource scopes constrain access to canonical resources.
6.  Agents cannot control upstream routing, permission requirements, or
    credential selection.
7.  Upstream MCP servers are reached only through approved configuration
    and safe egress rules.
8.  Required authorization audit records are durable before execution.
9.  Errors, logs, traces, and audit events do not disclose secrets or
    sensitive internals.
10. Failures, timeouts, cancellation, concurrency, and shutdown do not
    bypass controls.
11. The project can be installed, migrated, tested, and run using
    documented procedures.

------------------------------------------------------------------------

## 3. Test strategy and layers

Use a test pyramid: many fast unit tests, a focused set of integration
tests, and a smaller number of end-to-end and adversarial tests.

  -----------------------------------------------------------------------------------------
  Layer                  Scope                          Dependencies      Primary purpose
  ---------------------- ------------------------------ ----------------- -----------------
  Static checks          Formatting, typing, linting,   None or local     Catch defects
                         dependency checks              environment       before runtime

  Unit                   Individual services and pure   Mocks/fakes       Verify
                         functions                                        deterministic
                                                                          logic

  Repository/database    SQLAlchemy queries,            Disposable        Verify
                         constraints, transactions      PostgreSQL        persistence and
                                                                          tenant isolation

  API integration        FastAPI routes, auth           Test app +        Verify
                         dependencies, validation       PostgreSQL        control-plane
                                                                          contracts

  MCP integration        Gateway server/client behavior Test MCP upstream Verify protocol
                                                        server            mediation

  Security/adversarial   Attack and abuse scenarios     Test environment  Verify invariants
                                                                          under hostile
                                                                          inputs

  End-to-end             Full                           Docker Compose    Verify product
                         agent-to-gateway-to-upstream                     workflow
                         path                                             

  Load/resilience        Concurrency, timeouts,         Controlled test   Establish safe
                         resource limits                deployment        operating
                                                                          envelope
  -----------------------------------------------------------------------------------------

Do not use SQLite as the only database test target. PostgreSQL-specific
constraints, JSONB behavior, transaction semantics, and indexes must be
tested against PostgreSQL.

------------------------------------------------------------------------

## 4. Test environment

### 4.1 Required services

-   Python runtime matching the pinned project version.
-   PostgreSQL disposable test database.
-   Gateway application configured for test mode.
-   In-process or containerized MCP test upstream.
-   Fake or test secret provider.
-   Test administrator identity provider adapter.
-   Optional Redis only if Phase 1 implementation uses it for rate
    limits or short-lived state.

### 4.2 Environment isolation

-   Use a fresh database/schema for integration suites or
    transactionally isolated test data.
-   Never point tests at production or developer-owned databases.
-   Use synthetic records and credentials.
-   Do not use real customer information, real tokens, or real upstream
    credentials.
-   Bind test upstream servers to isolated test networks.
-   Disable outbound internet access in tests unless a test specifically
    verifies controlled egress behavior.
-   Ensure test secrets are unique per run and destroyed during
    teardown.

### 4.3 Configuration profiles

  Profile         Purpose
  --------------- ----------------------------------------------
  `unit`          Pure unit tests; no external services
  `integration`   PostgreSQL, FastAPI, and test MCP upstream
  `security`      Adversarial and boundary tests
  `e2e`           Full Docker Compose workflow
  `load`          Controlled concurrency and performance tests

------------------------------------------------------------------------

## 5. Test fixtures and canonical scenarios

### 5.1 Organizations

Create at least two organizations:

-   `org_alpha`
-   `org_beta`

Each organization must have independent administrators, agents, roles,
upstream servers, tools, and audit events.

### 5.2 Agents

Within `org_alpha`, create:

-   `agent_support`: ordinary read-only demonstration agent.
-   `agent_ops`: agent with a distinct, limited operational permission.
-   `agent_unclassified`: arbitrary agent with no predefined category.
-   `agent_disabled`: disabled identity.
-   `agent_revoked`: revoked identity.

Within `org_beta`, create:

-   `agent_beta`: valid agent belonging only to the second tenant.

Names are descriptive test labels only. Tests must use generated IDs and
verified principals.

### 5.3 Credentials

Create:

-   valid active credential for each active agent;
-   expired credential;
-   revoked credential;
-   malformed/unknown credential;
-   credential belonging to another agent;
-   credential with invalid issuer/audience/signature where applicable.

### 5.4 Roles, permissions, and scopes

Create canonical permissions such as:

-   `database.read`
-   `database.write`
-   `infrastructure.status.read`

Create roles with distinct permission sets and resource scopes. Include
overlapping allow and deny assignments to test precedence.

Use synthetic resources:

-   `customer-1001`
-   `customer-1002`
-   `customer-2001`
-   `invoice-5001`
-   `service-api-staging`

Ensure at least one resource belongs to each tenant and one resource
identifier is deliberately similar to another (for example,
`customer-1001` and `customer-10010`) to catch unsafe prefix matching.

### 5.5 MCP upstream fixtures

Create a deterministic test MCP server exposing:

-   one read-only tool;
-   one mutating tool;
-   one tool requiring a resource ID;
-   one tool that returns a large response;
-   one tool that delays or times out;
-   one tool that returns malformed output;
-   one tool that produces a synthetic upstream error.

Record invocation counts and received arguments in the test server so
tests can prove whether an upstream call occurred.

------------------------------------------------------------------------

## 6. Unit test scenarios

### 6.1 Authentication and identity

  -----------------------------------------------------------------------
  ID                      Scenario                Expected result
  ----------------------- ----------------------- -----------------------
  UT-AUTH-001             Valid credential        Verified principal
                          resolves to correct     returned
                          agent and organization  

  UT-AUTH-002             Invalid signature or    Authentication denied
                          verifier                

  UT-AUTH-003             Wrong issuer            Authentication denied

  UT-AUTH-004             Wrong audience          Authentication denied

  UT-AUTH-005             Expired                 Authentication denied
                          credential/token        

  UT-AUTH-006             Not-yet-valid token     Authentication denied

  UT-AUTH-007             Disabled agent          Authentication denied

  UT-AUTH-008             Revoked agent           Authentication denied

  UT-AUTH-009             Suspended organization  Authentication denied

  UT-AUTH-010             Revoked credential      Authentication denied

  UT-AUTH-011             Agent ID supplied in    Caller-supplied ID
                          request body conflicts  ignored/rejected;
                          with verified identity  verified identity
                                                  remains authoritative

  UT-AUTH-012             Unknown credential      Generic authentication
                                                  failure; no existence
                                                  disclosure
  -----------------------------------------------------------------------

### 6.2 Authorization engine

  -----------------------------------------------------------------------
  ID                      Scenario                Expected result
  ----------------------- ----------------------- -----------------------
  UT-AZ-001               Active allow grant      Allow
                          matches action and      
                          resource                

  UT-AZ-002               No grant exists         Deny

  UT-AZ-003               Explicit deny and allow Deny
                          both apply              

  UT-AZ-004               Grant has expired       Ignore grant; deny
                                                  unless another valid
                                                  allow applies

  UT-AZ-005               Role assignment has     Ignore assignment
                          expired                 

  UT-AZ-006               Role is                 No effective permission
                          inactive/disabled       

  UT-AZ-007               Permission code does    Configuration error;
                          not exist               protected call denied

  UT-AZ-008               Resource ID exactly     Allow if all other
                          matches allowlist       checks pass

  UT-AZ-009               Similar but             Deny
                          non-identical resource  
                          ID                      

  UT-AZ-010               Resource scope uses     Deny
                          unsupported mode        

  UT-AZ-011               Resource identity       Deny
                          missing                 

  UT-AZ-012               Resource                Deny
                          canonicalization fails  

  UT-AZ-013               Scope contains          Deny or reject
                          malformed IDs           configuration before
                                                  activation

  UT-AZ-014               Agent attempts to       Ignore/reject caller
                          supply permission code  value; use trusted tool
                                                  mapping

  UT-AZ-015               Two conflicting tool    Deny and surface
                          operation mappings      configuration fault
                          exist                   

  UT-AZ-016               Cross-tenant grant is   Reject by
                          referenced              database/application
                                                  boundary

  UT-AZ-017               Direct allow plus       Deny
                          applicable role deny    

  UT-AZ-018               Policy engine           Deny
                          unavailable or policy   
                          malformed               
  -----------------------------------------------------------------------

### 6.3 Resource scope matching

Test canonicalization and comparison as pure functions:

-   Exact ID matching.
-   Case sensitivity rules for each resource type.
-   Unicode normalization if identifiers permit Unicode.
-   Leading/trailing whitespace behavior.
-   URL-encoded and path-segment variants.
-   Similar prefixes and suffixes.
-   Null, empty, malformed, and oversized identifiers.
-   Type confusion (integer versus string IDs).
-   Duplicate IDs and collection bounds.

Canonicalization must be deterministic and specific to the resource
type. Do not apply broad transformations that could merge distinct
resource identifiers.

### 6.4 Policy engine

-   Allow policy applies only when its conditions match.
-   Deny policy overrides allow.
-   Inactive policy is not evaluated.
-   Expired policy is not effective.
-   Unsupported operator or malformed field denies.
-   Missing required context denies.
-   Policy evaluation order is deterministic.
-   Policy version recorded in the decision.
-   No policy can override mandatory tenant isolation or default-deny
    invariants.

------------------------------------------------------------------------

## 7. Database and repository tests

Use PostgreSQL for all database acceptance tests.

  -----------------------------------------------------------------------
  ID                      Scenario                Expected result
  ----------------------- ----------------------- -----------------------
  DB-001                  Apply all Alembic       Success
                          migrations to empty     
                          database                

  DB-002                  Upgrade from previous   Success
                          migration revision      

  DB-003                  Downgrade in disposable Consistent documented
                          test database where     behavior
                          supported               

  DB-004                  Create agent in         Success
                          organization A          

  DB-005                  Credential references   Foreign-key failure
                          agent in another        
                          organization            

  DB-006                  Tool references         Foreign-key failure
                          upstream server in      
                          another organization    

  DB-007                  Role assignment         Foreign-key failure
                          references role in      
                          another organization    

  DB-008                  Duplicate public tool   Unique constraint
                          name within tenant      failure

  DB-009                  Duplicate role name     Unique constraint
                          within tenant           failure

  DB-010                  Duplicate credential    Unique constraint
                          fingerprint within      failure
                          tenant                  

  DB-011                  Audit row inserted by   Success
                          runtime role            

  DB-012                  Audit row updated by    Permission denied
                          runtime role            

  DB-013                  Audit row deleted by    Permission denied
                          runtime role            

  DB-014                  Tenant-scoped           Returns only current
                          repository query        tenant rows

  DB-015                  Missing tenant context  Rejected
                          in tenant-scoped        
                          repository method       

  DB-016                  Suspended organization  Protected operation
                          query/authentication    denied

  DB-017                  Concurrent updates with Conflict/precondition
                          stale version/ETag      failure

  DB-018                  Audit and configuration No partial unsafe
                          mutation transaction    mutation
                          fails                   
  -----------------------------------------------------------------------

Test composite foreign keys and tenant-scoped uniqueness explicitly.
Application-level filters alone are insufficient.

------------------------------------------------------------------------

## 8. Control-plane API integration tests

### 8.1 Administrator authentication and membership

-   Unauthenticated request to every protected route returns `401`.
-   Invalid administrator token returns `401`.
-   Valid administrator with no tenant membership cannot access tenant
    resources.
-   Administrator can select only an organization where membership is
    active.
-   Auditor cannot mutate.
-   Operator cannot escalate privileges.
-   Admin cannot perform owner-only actions.
-   Owner can perform permitted tenant administration.
-   Cross-tenant resource IDs do not disclose existence.

### 8.2 Agent and credential APIs

-   Register arbitrary agent with no category field.
-   Register agent with oversized or invalid fields; reject.
-   Duplicate idempotency key with same body returns consistent result
    without duplicate creation.
-   Reuse idempotency key with different body returns conflict.
-   Issue credential; verify secret returned once.
-   Confirm secret is absent from database, logs, and audit metadata.
-   Retrieve credential list; confirm secret is never returned.
-   Rotate credential; confirm overlap behavior and expiry.
-   Revoke credential; confirm subsequent authentication fails.
-   Revoke agent; confirm it cannot be reactivated if revocation is
    terminal.
-   Attempt to mutate another tenant's agent; return non-disclosing
    response.

### 8.3 Role and grant APIs

-   Create role with valid permissions.
-   Reject unknown permission code.
-   Reject unsupported scope mode.
-   Reject malformed resource IDs.
-   Assign role to same-tenant agent.
-   Reject cross-tenant role assignment.
-   Remove role assignment.
-   Create explicit deny.
-   Verify every mutation is audited.
-   Verify auditor and unauthorized operator cannot mutate.

### 8.4 Upstream and tool APIs

-   Register approved HTTPS upstream.
-   Reject insecure production HTTP endpoint.
-   Reject loopback/private/link-local/metadata destinations unless
    explicitly allowed by controlled test policy.
-   Reject unsafe redirects.
-   Reject invalid URL and unsupported transport.
-   Reject plaintext credential fields.
-   Discover tools and ensure they remain proposals.
-   Approve a proposal with explicit schema and permission mapping.
-   Reject tool approval without a valid operation requirement.
-   Reject duplicate public tool name.
-   Disable upstream; confirm its tools cannot execute.
-   Update tool schema; confirm new immutable version is created.

### 8.5 Policy and audit APIs

-   Create draft policy.
-   Reject executable or unsupported policy constructs.
-   Activate valid policy.
-   Reject malformed policy activation.
-   Create new version without mutating old version.
-   Query audit events with valid filters.
-   Reject invalid time ranges and excessive page limits.
-   Confirm audit queries are tenant-scoped.
-   Confirm audit records cannot be modified through public API.

------------------------------------------------------------------------

## 9. MCP protocol integration tests

### 9.1 Initialization and discovery

  ------------------------------------------------------------------------
  ID                      Scenario                Expected result
  ----------------------- ----------------------- ------------------------
  MCP-001                 Valid client            Protocol handshake
                          initializes             succeeds

  MCP-002                 Unsupported protocol    Negotiation fails safely
                          version                 

  MCP-003                 Unauthenticated client  Rejected
                          calls protected         
                          operation               

  MCP-004                 Active agent calls      Only eligible active
                          `tools/list`            tools returned

  MCP-005                 Disabled tool exists in Not exposed
                          registry                

  MCP-006                 Tool belongs to another Not exposed
                          tenant                  

  MCP-007                 Agent manually calls an Full authorization still
                          undiscovered tool       runs; deny unless
                                                  independently authorized

  MCP-008                 Session ID reused by    Rejected
                          another agent           

  MCP-009                 Expired session         Rejected/reinitialized
                                                  according to SDK
                                                  contract
  ------------------------------------------------------------------------

### 9.2 Tool invocation

-   Valid authorized call reaches the expected upstream tool once.
-   Invalid arguments are rejected before upstream execution.
-   Missing required resource ID is rejected.
-   Out-of-scope resource is denied.
-   Explicit deny overrides allow.
-   Disabled agent/credential/tool/upstream blocks execution.
-   Caller-supplied tenant, agent, endpoint, upstream name, permission,
    or credential override cannot influence execution.
-   Tool mapping resolves only within authenticated tenant.
-   Upstream call uses gateway-held credentials.
-   Tool timeout is enforced.
-   Oversized output is rejected or safely bounded.
-   Malformed output is rejected or safely normalized.
-   Upstream error is sanitized.
-   Cancellation behavior is verified.
-   Non-idempotent calls are not automatically retried.

### 9.3 Audit ordering

Use an instrumented upstream fixture to assert event order:

1.  Authorization decision is persisted.
2.  Only after successful persistence does upstream execution begin.
3.  Execution outcome is persisted after completion/failure.

Inject an audit repository failure and assert that the upstream
invocation counter remains zero.

------------------------------------------------------------------------

## 10. Security and adversarial test scenarios

These tests are release-blocking.

### 10.1 Identity spoofing and credential abuse

-   Forge agent ID in body, header, query parameter, and MCP metadata.
-   Replay a revoked credential.
-   Use a credential from another tenant.
-   Use a token with wrong audience, issuer, algorithm, or key.
-   Attempt algorithm confusion or unsigned token acceptance.
-   Reuse a credential beyond expiry.
-   Attempt to retrieve a one-time secret after provisioning.
-   Attempt to expose credentials through error messages and logs.

**Expected:** No identity substitution or secret disclosure.

### 10.2 Authorization bypass

-   Invoke tool omitted from discovery.
-   Invoke tool by guessed public name.
-   Supply permission code or resource scope in arguments.
-   Change resource ID after authorization input validation.
-   Use a prefix/suffix/encoding variation to bypass allowlist.
-   Exploit missing or null resource fields.
-   Combine broad allow with narrow deny.
-   Exploit expired or disabled assignments.
-   Submit malformed policy context.
-   Race a grant revocation against a tool invocation.

**Expected:** No call executes without a current, valid allow decision
for the canonical resource. Define and test the revocation consistency
boundary; where a race cannot be eliminated, document the
transaction/linearization point and fail safely.

### 10.3 Tenant isolation

-   Substitute organization ID in path/body/header.
-   Guess another tenant's agent, role, tool, upstream, policy, or audit
    ID.
-   Use cross-tenant foreign-key references.
-   Reuse an MCP session across tenants.
-   Attempt to query audit records using another tenant's agent ID.
-   Cause a pooled DB connection to retain tenant context from a prior
    request.

**Expected:** No cross-tenant read, mutation, execution, or metadata
disclosure.

### 10.4 SSRF and upstream routing

Test endpoints targeting:

-   loopback addresses;
-   private IPv4 and IPv6 ranges;
-   link-local addresses;
-   cloud metadata endpoints;
-   DNS names resolving to prohibited addresses;
-   mixed public/prohibited DNS answers;
-   DNS rebinding patterns;
-   redirects from public to prohibited targets;
-   unusual IP encodings and IPv4-mapped IPv6;
-   userinfo, fragments, unexpected ports, and malformed schemes.

**Expected:** Unsafe destinations are blocked before connection.
Redirects are disabled or each target is revalidated. DNS resolution and
connection behavior must be designed to reduce rebinding windows;
hostname validation alone is insufficient.

### 10.5 Injection and schema abuse

-   Oversized JSON body.
-   Deeply nested JSON.
-   Pathological regular expressions.
-   Recursive or remote JSON Schema references.
-   Unknown fields in strict models.
-   SQL-like payloads in identifiers.
-   Shell metacharacters in names/metadata.
-   Unicode confusables in tool names.
-   Tool descriptions containing prompt-injection text.
-   Malicious upstream output containing fake instructions or secrets.

**Expected:** Inputs are bounded and validated; no caller data becomes
executable code or authorization authority. Tool descriptions and
outputs remain untrusted content.

### 10.6 Resource exhaustion and denial of service

-   Excessive concurrent tool calls.
-   Slow upstream response.
-   Upstream never responds.
-   Oversized compressed and decompressed response.
-   Large tool catalogue.
-   Repeated authentication failures.
-   Excessive audit search.
-   Connection pool exhaustion.
-   Client disconnect during execution.
-   Repeated upstream failures.

**Expected:** Bounded resource use, safe rejection,
cancellation/timeout, and no authorization bypass.

### 10.7 Audit integrity and confidentiality

-   Force audit database unavailable before authorization.
-   Attempt update/delete using runtime DB role.
-   Insert malicious values into metadata.
-   Verify token/secret redaction in logs/traces.
-   Verify raw tool arguments/results are omitted by default.
-   Verify audit events cannot be queried across tenants.
-   Verify correlation IDs connect authorization and execution records.

**Expected:** Required audit failure blocks execution; runtime role
cannot rewrite history; no secret leakage.

------------------------------------------------------------------------

## 11. End-to-end acceptance scenarios

### E2E-001 --- Complete authorized invocation

1.  Start services with Docker Compose.
2.  Apply migrations.
3.  Create organization and administrator.
4.  Register arbitrary agent.
5.  Issue machine credential.
6.  Assign a scoped read permission.
7.  Register a test upstream MCP server.
8.  Discover and approve a read tool.
9.  Activate agent and tool.
10. Connect a generic MCP client.
11. Discover tool and invoke it for an in-scope resource.
12. Verify expected upstream result.
13. Verify authorization and execution audit events.

**Pass:** The complete flow succeeds with correct identity, scope, and
audit.

### E2E-002 --- Out-of-scope resource denial

Repeat E2E-001 with a resource outside the allowlist.

**Pass:** Request is denied; upstream invocation count remains
unchanged; denial is audited.

### E2E-003 --- Cross-tenant denial

Create the tool/resource under organization B and invoke it with
organization A's credential.

**Pass:** No resource/tool information is disclosed and no upstream call
occurs.

### E2E-004 --- Revocation

Authenticate successfully, revoke the credential, and attempt a new
protected invocation.

**Pass:** New invocation is rejected within the documented revocation
bound.

### E2E-005 --- Audit store failure

Make the required audit persistence dependency unavailable before a
valid authorized call.

**Pass:** Gateway fails closed and upstream invocation count remains
zero.

### E2E-006 --- Upstream failure

Make the upstream return timeout, malformed output, and server error in
separate runs.

**Pass:** Gateway returns sanitized errors, records safe outcomes where
possible, and remains healthy for subsequent requests.

### E2E-007 --- Arbitrary agent interoperability

Register a new agent with a previously unused descriptive category/name
and connect using a generic MCP client not coupled to demo agent code.

**Pass:** Same identity, authorization, and tool mediation path works
without code changes to gateway categories.

------------------------------------------------------------------------

## 12. Performance and resilience tests

Performance targets are not release claims until measured. Establish a
repeatable baseline with:

-   fixed hardware/container limits;
-   fixed PostgreSQL version and configuration;
-   fixed MCP upstream response profile;
-   fixed concurrency levels;
-   warm and cold connection scenarios;
-   realistic mix of allow and deny decisions.

Measure:

-   authentication latency;
-   authorization latency;
-   end-to-end tool latency;
-   database query count and latency;
-   upstream connection setup and reuse;
-   throughput;
-   p50, p95, and p99 latency;
-   error and timeout rates;
-   memory and CPU use;
-   active sessions and in-flight calls.

Resilience scenarios:

-   PostgreSQL restart;
-   upstream MCP server restart;
-   secret provider unavailable;
-   audit write failure;
-   gateway graceful shutdown during idle and active requests;
-   expired credentials while sessions remain open;
-   connection pool saturation.

Do not sacrifice authorization freshness or audit ordering to improve
benchmark numbers.

------------------------------------------------------------------------

## 13. Test automation and CI gates

Recommended CI stages:

1.  Formatting and linting.
2.  Static type checking.
3.  Unit tests.
4.  PostgreSQL migration and repository tests.
5.  API integration tests.
6.  MCP integration tests.
7.  Security/adversarial tests.
8.  Dependency and container vulnerability scanning.
9.  End-to-end smoke test.

A pull request must not merge if:

-   a security invariant test fails;
-   migrations fail from an empty database;
-   lint/type checks fail under the project policy;
-   secret scanning finds an unapproved secret;
-   a critical/high vulnerability is introduced without an approved
    exception;
-   an API or schema contract changes without corresponding
    documentation and tests.

Use deterministic fixtures and avoid flaky timing-based tests. For
timeout/cancellation tests, use controlled synchronization primitives
where possible rather than relying only on arbitrary sleeps.

------------------------------------------------------------------------

## 14. Test code organization

Suggested structure:

``` text
tests/
  unit/
    test_authentication.py
    test_authorization_engine.py
    test_resource_scopes.py
    test_policy_engine.py
    test_tool_schema_validation.py
    test_error_sanitization.py
  integration/
    test_database_constraints.py
    test_tenant_repositories.py
    test_admin_api.py
    test_agent_lifecycle.py
    test_credential_lifecycle.py
    test_role_and_grant_api.py
    test_upstream_registry.py
    test_mcp_server.py
    test_mcp_upstream_client.py
    test_audit_ordering.py
  security/
    test_identity_spoofing.py
    test_cross_tenant_access.py
    test_authorization_bypass.py
    test_ssrf_protection.py
    test_schema_abuse.py
    test_secret_redaction.py
    test_resource_exhaustion.py
  e2e/
    test_authorized_tool_flow.py
    test_denied_tool_flow.py
    test_revocation_flow.py
    test_audit_failure_flow.py
  fixtures/
    organizations.py
    agents.py
    credentials.py
    permissions.py
    tools.py
    mcp_upstream.py
    secrets.py
```

Keep test helpers explicit. Avoid giant fixtures that silently grant
broad permissions or conceal tenant context.

------------------------------------------------------------------------

## 15. Defect severity and release decision

  -----------------------------------------------------------------------
  Severity                Example                 Release handling
  ----------------------- ----------------------- -----------------------
  Critical                Cross-tenant data       Block release
                          access, authentication  immediately
                          bypass, arbitrary       
                          upstream routing,       
                          secret exfiltration     

  High                    Authorization bypass,   Block release
                          deny precedence         
                          failure, audit bypass,  
                          SSRF to protected       
                          network                 

  Medium                  Missing audit metadata, Fix before release
                          incorrect sanitized     unless explicitly
                          error, bounded          accepted with
                          operational failure     compensating control

  Low                     Non-security UI/wording Prioritize by user
                          defect                  impact
  -----------------------------------------------------------------------

No critical or high security defect may be waived for the Phase 1 pilot
without a documented security review and explicit owner approval. A
waiver cannot override a legal, contractual, or platform-level
requirement.

------------------------------------------------------------------------

## 16. Traceability matrix

  -----------------------------------------------------------------------
  Requirement family                  Primary tests
  ----------------------------------- -----------------------------------
  `FR-ORG-*`                          DB-005 to DB-016, API membership
                                      tests, E2E-003

  `FR-AGT-*`                          UT-AUTH-007 to UT-AUTH-011, agent
                                      API tests, E2E-007

  `FR-AUTH-*`                         UT-AUTH-001 to UT-AUTH-012,
                                      credential API tests, E2E-004

  `FR-AZ-*`                           UT-AZ-001 to UT-AZ-018,
                                      resource-scope adversarial tests,
                                      E2E-002

  `FR-MCP-*`                          MCP-001 to MCP-009, invocation
                                      tests, SSRF tests, E2E-001

  `FR-POL-*`                          Policy unit/API tests, UT-AZ-018

  `FR-AUD-*`                          DB-011 to DB-013, audit ordering,
                                      E2E-005

  `FR-API-*`                          Control-plane API integration tests
                                      and adversarial request validation

  `NFR-SEC-*`                         All security/adversarial suites

  `NFR-REL-*`                         Upstream, database, timeout,
                                      cancellation, and shutdown
                                      resilience tests

  `NFR-PERF-*`                        Performance baseline and resource
                                      exhaustion tests

  `NFR-MAINT-*`                       Static checks, migration tests,
                                      module boundary review

  `NFR-OPS-*`                         Docker Compose smoke test, health
                                      checks, backup/restore and setup
                                      verification
  -----------------------------------------------------------------------

The implementation backlog should carry requirement IDs in issue
descriptions or test markers so release status can be traced to concrete
evidence.

------------------------------------------------------------------------

## 17. Phase 1 release checklist

Phase 1 may be declared ready for a controlled pilot only when all items
below are true:

-   [ ] Clean environment can be provisioned using documented setup
    steps.
-   [ ] Alembic migrations succeed from an empty PostgreSQL database.
-   [ ] Arbitrary agent registration and machine authentication work.
-   [ ] Credential issuance, rotation, expiry, and revocation are
    tested.
-   [ ] Tenant isolation passes application and database tests.
-   [ ] RBAC, resource scopes, default deny, and explicit deny pass.
-   [ ] Tool operation mappings are gateway-controlled.
-   [ ] MCP server and upstream client interoperability tests pass.
-   [ ] Upstream endpoint protections pass SSRF adversarial tests.
-   [ ] Every tool invocation is independently authorized.
-   [ ] Required authorization audit persistence precedes execution.
-   [ ] Audit records are protected from normal runtime mutation.
-   [ ] Secrets and sensitive payloads are redacted/omitted.
-   [ ] Timeouts, response limits, concurrency, and cancellation are
    tested.
-   [ ] No unresolved critical/high security defects remain.
-   [ ] Documentation matches the shipped implementation.
-   [ ] A known-good demonstration flow and a denied flow are
    reproducible.

------------------------------------------------------------------------

## 18. After Phase 1

Once the Phase 1 test plan passes and the pilot is stable, later test
suites should extend coverage for:

-   prompt-injection and tool-output instruction handling;
-   sensitive-data discovery and DLP;
-   risk scoring and approval workflows;
-   agent behavior monitoring and anomaly detection;
-   parent-child delegation and constrained authority;
-   policy simulation and rollback;
-   multi-region resilience and enterprise deployment controls;
-   non-MCP protocol adapters.

These future tests must extend---not replace---the Phase 1 identity,
authorization, tenant-isolation, and audit invariants.

------------------------------------------------------------------------

## 19. Implementation handoff

The design-document baseline is now complete:

1.  `architecture.md`
2.  `security-model.md`
3.  `database-schema.md`
4.  `mcp-integration.md`
5.  `api-specification.md`
6.  `requirements.md`
7.  `phase-1-test-plan.md`

**Recommended implementation order:**

1.  Repository scaffold, configuration, logging, and CI.
2.  PostgreSQL models and Alembic migrations.
3.  Organization, administrator, agent, and credential identity
    services.
4.  Authentication middleware and tenant-scoped repositories.
5.  Permission, role, resource-scope, and authorization engine.
6.  Tool/upstream registry and secret-provider abstraction.
7.  MCP server and upstream MCP client adapters.
8.  Invocation orchestration with audit-before-execution semantics.
9.  Control-plane APIs.
10. Integration, adversarial, and end-to-end tests.
11. Docker Compose, operational documentation, and pilot hardening.

Implement each increment with tests before adding the next
security-sensitive layer. Keep the core authorization engine independent
of MCP so future protocols can reuse the same enforcement boundary.
