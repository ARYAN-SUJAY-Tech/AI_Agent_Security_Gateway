# Milestone 6 review and release evidence

- Scope: Milestone 6 (MCP data plane) and its hardening work packages
  WP6.0–WP6.6 from the build specification of 27 November 2026.
- Baseline: `main` at `0be08c8` plus the uncommitted Milestone 6 working tree.
- Status: every finding from the WP6.0 review is fixed or documented as a
  limitation, and every gate in specification section 8 has recorded evidence
  below. The commit, push and release tag are left to the maintainer.

## 1. Baseline before hardening (WP6.0, 27 November 2026)

| Item | Value |
|---|---|
| Python | 3.12.3 |
| MCP SDK | `mcp==2.3.0`; transitive `httpx2==2.16.0` (unpinned at the time) |
| Alembic head | `0007_credential_rotation` |
| Ruff / format / Mypy | pass / pass / pass (47 files) |
| Tests | 58 passed, 8 skipped. PostgreSQL was not run because Docker was not running. |
| MCP interoperability | no real-client tests existed |

## 2. Decisions taken

The specification's "DECISION" points were resolved as follows. The rationale
is in the ADRs.

| Decision | Choice | Where |
|---|---|---|
| Egress proxy product | Squid (`ubuntu/squid`, pinned by digest). Its rules are generated from `UPSTREAM_ALLOWED_DESTINATIONS`. | ADR 0007 |
| Invocation record | Append-only `audit_events` sequence (`tool.dispatch` → `tool.execution`), not a mutable table. This keeps ADR 0002. | ADR 0008 |
| Active version | `tools.active_version_id` with a composite foreign key and check constraint, backfilled by `0008` | ADR 0009 |
| Unsafe upstream responses | Refused, not decoded: compressed bodies, redirects, `input_required` | ADR 0008 |
| Vulnerable dependencies | Upgraded: FastAPI 0.165.0 / Starlette 1.10.0, PyJWT 2.15.1, anyio 4.16.0, python-dotenv 1.2.4, pytest 9.2.0 / pytest-asyncio 1.5.0 | §5 |

## 3. Findings and resolution

Each finding ID is used in the names of the regression tests:
- `backend/tests/test_m6_review_findings.py` — `F`;
- `backend/tests/test_mcp_hardening_units.py` — `U`;
- `backend/tests/test_mcp_interoperability.py` — `I`, with real SDK client,
  real upstream and PostgreSQL.

| ID | Finding (WP6.0) | Resolution | Evidence |
|---|---|---|---|
| M6-F01 | Upstream body fully buffered and parsed before the size check; compressed and SSE totals unbounded | Byte counting while streaming on decoded bytes; `Content-Length` precheck; encoded bodies refused; SSE per-event and total limits; header limit | F: `test_f01_unsafe_responses_abort_near_the_limit` (7 modes), `test_f01_slow_drip_*`; I: `test_oversized_response_is_cut_and_outcome_unknown` |
| M6-F02 | SDK replayed `tools/call` on `input_required` (11 upstream calls for 1 invocation) | `session.send_request(CallToolRequest)`; `input_required` refused | F: `test_f02_*` (exactly 1 upstream call) |
| M6-F03 | Outbound client inherited `HTTP(S)_PROXY` | Gateway-built client with `trust_env=False` | F: `test_f03_*` |
| M6-F04 | Any port on an allowlisted host was accepted | Exact `(scheme, host, port)` allowlist | F: `test_f04_*`; I: `test_rejected_endpoint_port_is_never_contacted` |
| M6-F05 | The development exception admitted metadata addresses | Metadata, link-local and special ranges are always blocked | F: `test_f05_*` (3 metadata addresses); U: `test_address_policy` |
| M6-F06 | Production accepted the private-network flag | Refused outside local/test; production also needs the proxy and cursor secret | F: `test_f06_*`; U: `test_production_settings_refuse_unsafe_egress` |
| M6-F07 | No `dispatched` record before sending | `tool.dispatch` committed first; a write failure means no call | F: `test_f07_*` (2); I: `test_allowed_call_is_audited_before_and_after_dispatch` |
| M6-F08 | Timeout or cancellation after dispatch recorded as `failure` | `unknown` outcome; cancellation recorded in a shielded scope | F: `test_f08_*` (3); I: `test_timeout_after_dispatch_is_outcome_unknown` |
| M6-F09 | An outcome-write failure told the agent the call failed | Outcome-unknown error with the correlation ID, plus `asg.alert.outcome_write_failed` | F: `test_f09_*`; U: `test_operational_alert_fields_reach_structured_logs` |
| M6-F10 | Unbounded composition and `$ref` fan-out (7.1 s per validation) | Expansion, branch, reference and pattern bounds; cycles and scope keywords refused; validation in a worker thread | F: `test_f10_*`; U: `test_unsafe_schemas_are_rejected`, `test_reference_fan_out_*` |
| M6-F11 | Extra `tools/list` on every call; untrusted upstream schemas on the call path | SDK output validation bypassed; approved schema enforced instead | F: `test_f11_*` |
| M6-F12 | Unbounded wait for a concurrency slot | Slot wait bounded by the call deadline; slot released on every path | F: `test_concurrency_slots_do_not_leak_*`, `test_f08_cancellation_*` |
| M6-F13 | DNS check and connect resolved separately (rebinding) | Pinned connections in direct mode; single resolution at the proxy in proxy mode | F: `test_f13_*`, `test_proxy_mode_routes_*`, `test_mixed_public_and_private_answers_*` |
| M6-F14 | No egress proxy or network isolation | Compose `asg_internal` (internal-only) network plus the Squid proxy | §4 egress gate |
| M6-F15 | SDK followed same-origin redirects | All 3xx responses refused | F: `test_f01_*[redirect]` |
| M6-F16 | Schema could not express `unknown`; no reconciler | Migration `0008` and the reconciler with an advisory lock | I: `test_reconciler_marks_stale_dispatch_unknown_once` |
| M6-F17 | No real interoperability tests | Controlled upstream fixture; SDK client through the gateway in both eras | I: 29 tests |
| M6-F18 | Existence oracle inside a tenant; schema probing before authorization | Identical message for unknown and denied tools; validation after authorization | F: `test_f18_*` (2); I: `test_cross_tenant_call_is_indistinguishable_*` |
| M6-F19 | Discovery ignored denies and policies | Discovery uses the authorization evaluator (`discoverable_tool_ids`) | I: `test_handshake_and_tools_list_show_only_allowed_tools` (both eras), `test_revocation_is_visible_immediately` |
| M6-F20 | No ordering or cursor; silent truncation | Ordered pages; HMAC cursors bound to tenant and agent | I: `test_pagination_*`; U: cursor tests |
| M6-F21 | "Latest version" semantics; mixed configuration | Explicit active version (foreign key and check constraint); audited rollback | I: `test_database_enforces_one_valid_active_version`, `test_rollback_*`, `test_migration_0008_backfills_*` |
| M6-F22 | Listed schema differed from the enforced schema | Both use the active version | I: `test_rollback_*` (the listed schema follows the active version) |
| M6-F23 | No CI, dependency audit or secret scan | `.github/workflows/ci.yml` with quality, postgres, supply-chain and egress jobs | §4 |
| M6-F24 | No lock file | `constraints.txt` plus `scripts/check_dependency_lock.py`, used by Docker and CI | §4 |
| M6-F25 | Stray empty `config.py.tmp` | Deleted | — |

Controls confirmed in WP6.0 as already holding are now covered by tests:
- I-5, audit before execution: F `test_authorization_audit_failure_*`; I
  `test_authorization_audit_failure_blocks_execution`, which injects a
  failure through a PostgreSQL trigger;
- deny before dispatch;
- the inbound credential is never forwarded: F
  `test_inbound_style_credentials_*`; I asserts no `authorization` header
  reaches the upstream;
- `Mcp-Method`/`Mcp-Name` consistency: I
  `test_mismatched_routing_headers_are_rejected_before_authorization` (4
  cases) with a passing control case.

## 4. Release gates (specification section 8)

All runs were on 28 November 2026. The tests used a fresh virtualenv installed
with `pip install --constraint constraints.txt -e '.[dev]'` and a disposable
PostgreSQL 17.6 container.

| Gate | Evidence | Result |
|---|---|---|
| Code quality | `python scripts/check_dependency_lock.py` (22 direct, 57 locked); `pip check`; `ruff check backend scripts deploy`; `ruff format --check backend scripts deploy`; `mypy backend/app` (53 files) | pass |
| Tests | `ASG_TEST_DATABASE_URL=… pytest -ra`: **211 passed, 0 skipped**, run twice. Without a database: 174 passed, 37 skipped (PostgreSQL-only tests). | pass |
| Migration upgrade path | `alembic upgrade head` → `downgrade -1` → `upgrade head` on PostgreSQL; `alembic heads` = `0008_invocation_outcomes`; the backfill test passes | pass |
| MCP interoperability | `test_mcp_interoperability.py`: real `mcp.Client` → gateway (uvicorn) → controlled upstream; `mode="auto"` negotiates 2026-07-28 via `server/discover`, `mode="legacy"` uses `initialize`. The raw upstream also exercises the client's fallback from `server/discover` to `initialize`. | pass |
| Authorization | Default deny, explicit deny, expiry/revocation, scope, cross-tenant, and revoked credential, agent or organization (401) tested end to end, each asserting **0 upstream calls** | pass |
| Audit | Audit failure blocks execution (trigger fault injection); `success`, `failure` and `unknown` distinguished; reconciler; outcome-write failure reported with the correlation ID | pass |
| Network | `deploy/egress/verify_egress.py` inside the rebuilt `api` container (Compose project `asg-egress-verify`): direct IPv4 and IPv6 egress "Network is unreachable"; the proxy refuses a non-allowlisted host, an allowlisted host on port 22, `169.254.169.254`, loopback, `10.0.0.1` and `postgres:5432`; the proxy allows `example.com:443`. **10/10 PASS** | pass |
| Operational safety | Timeouts, slow-drip, cancellation, slot release, size, header, encoding and redirect limits, malformed results, sanitized errors | pass |
| Documentation | README, ADR 0006 (amended), ADR 0007–0009, `docs/configuration.md`, `docs/migrations.md`, `docs/operations/runbook.md`, security-model threat notes | done |
| Supply chain | `pip-audit -r constraints.txt --no-deps`: **no known vulnerabilities** (after the upgrades in §5); `gitleaks git` over the full history (7 commits): **no leaks** | pass |
| Container | Image rebuilt with the lock; `alembic upgrade head` inside the container reaches `0008`; `/health/ready` is 200 through the edge forwarder | pass |

CI runs the same gates on every push and pull request
(`.github/workflows/ci.yml`). The postgres job fails if any test is skipped.

## 5. Dependency security upgrades

`pip-audit` on the original pins reported known vulnerabilities:
- **PyJWT 2.10.1** (14 advisories), including an algorithm allow-list bypass
  and missing `crit` header validation. Both are relevant to administrator
  OIDC validation.
- **Starlette 0.50.0** (5 advisories), including Host-header and request-URL
  reconstruction issues that are relevant to MCP transport security.
- **anyio 4.10.0** (2), **python-dotenv 1.2.1** (1), **pytest 8.4.2** (1).

All were upgraded to fixed releases. The only code changes the upgrades
needed:
- a now-redundant `cast` in `auth/admin.py`;
- a route-introspection test, which now uses the public OpenAPI paths.

The MCP SDK stays pinned at 2.3.0.

## 6. Remaining limitations

These are carried forward, with owning milestones, in
`docs/operations/runbook.md` §7:
- no upstream secret provider (M8);
- no admin API for onboarding and approval (M7);
- per-process concurrency only (M10);
- top-level single resource IDs only (M9);
- no tamper evidence for audit rows (M10);
- recursive schemas refused, and regex backtracking only partly bounded;
- the lock pins versions but not hashes.

The local Compose proxy blocks private ranges, so the M7A demonstration needs
a reviewed development exception for in-Compose mock upstreams.
