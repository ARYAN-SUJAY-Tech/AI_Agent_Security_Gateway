# Milestone 7 release evidence: control plane and tool governance

- Scope: WP7.1 (upstream registry), WP7.2 (proposals, approval and pinning) and
  WP7.3 (version lifecycle and mappings), from the build specification of
  27 November 2026.
- Baseline: `main` at `76eeb9b` (Milestone 6).
- Design: [ADR 0010](adr/0010-control-plane-and-tool-definition-integrity.md).
  Usage: [control-plane.md](control-plane.md).
- The independent review in a fresh session (spec §9, "Before closing a
  milestone") is still to be done before tagging.

## Acceptance criteria

| Work package | Criterion | Evidence (`backend/tests/test_control_plane.py` unless noted) |
|---|---|---|
| WP7.1 | Role and cross-tenant tests pass for every route | `test_role_matrix_for_every_route`: 27 routes × operator/auditor. `test_cross_tenant_access_is_denied_for_every_route`: another tenant's IDs give 404, a forged `X-Organization-ID` gives 403, and listings are empty. |
| WP7.1 | Disabling an upstream blocks the next call | `test_disabling_an_upstream_blocks_the_next_call` (0 upstream calls after disable) |
| WP7.1 | Optimistic concurrency; audit with actor, before/after digest and reason | `test_optimistic_concurrency_on_upstream_updates` (428, 412, ETag increments, `changed_fields`, `reason`) |
| WP7.1 | Destinations validated at write time and at connect time | `test_destinations_are_validated_at_write_time` (unlisted host, wrong port, userinfo; endpoint change on an active upstream gives 409); connect-time checks are covered by the M6 tests |
| WP7.2 | A changed upstream definition can never become active without approval | `test_upstream_drift_quarantines_and_never_activates_without_approval`, `test_stale_deprecated_version_cannot_activate_after_drift`, `test_digest_must_match_on_propose_and_approve` |
| WP7.2 | Concurrent approvals yield one winner | `test_concurrent_approvals_yield_exactly_one_winner` (200 + 409, exactly one audit event) |
| WP7.2 | Diff, suspicious-text flags, collisions and look-alikes; approver differs from proposer | `test_proposal_review_shows_flags_and_untrusted_definition`, `test_lookalike_public_name_is_refused`, `test_separation_of_duties_for_high_risk_tools`; `test_governance_units.py` (flags, homoglyph skeletons, diff) |
| WP7.2 | Scheduled and on-demand re-check | `test_scheduled_drift_check_runs_as_system`, `test_tool_removed_upstream_is_quarantined`, `test_discovery_paginates_and_is_idempotent` |
| WP7.2 | Upstream annotations are not trusted for authorization | `test_annotations_are_flagged_as_untrusted`; authorization reads only versioned mappings |
| WP7.3 | An admin completes register, discover, approve, activate, grant, invoke and rollback through the API only | `test_admin_completes_the_full_lifecycle_through_apis_only` (real OIDC, the real MCP client, PostgreSQL) |
| WP7.3 | Declarative extraction; missing or ambiguous IDs deny | `test_governance_units.py` JSON Pointer tests; dry-run `RESOURCE_IDENTITY_REQUIRED` |
| WP7.3 | Dry-run returns the decision and extracted resource without calling the upstream | `test_dry_run_explains_without_calling_upstream` (0 upstream calls, no agent decision event) |
| WP7.3 | States enforced; one active version | `test_database_enforces_the_version_state_machine` (trigger and partial unique index) |

## Gates (8 December 2026)

| Gate | Command / evidence | Result |
|---|---|---|
| Lock | `python scripts/check_dependency_lock.py` (22 direct, 57 locked); `pip check` | pass |
| Lint / format / types | `ruff check backend scripts deploy`; `ruff format --check …` (82 files); `mypy backend/app` (63 files) | pass |
| Tests, no database | `pytest`: 223 passed, 59 skipped (PostgreSQL-only) | pass |
| Tests, PostgreSQL 17.6 | `ASG_TEST_DATABASE_URL=… pytest -ra`: **282 passed, 0 skipped** | pass |
| Migrations | `downgrade -1` ×2 (0009 → 0008 → 0007) with test data present, then `upgrade head`; `alembic heads` = `0009_tool_governance` | pass |
| Container | Image rebuilt from the lock; `alembic upgrade head` in the container reaches 0009; `/health/ready` 200; a new route without OIDC fails closed (503 `ADMIN_IDENTITY_PROVIDER_NOT_CONFIGURED`) | pass |
| Egress (regression) | `deploy/egress/verify_egress.py` in the rebuilt container: 0 failures | pass |
| Supply chain | `pip-audit -r constraints.txt --no-deps`: no known vulnerabilities. `gitleaks git`: no leaks. `gitleaks dir`: only the local `.env` and `.venv` packages. | pass |

## Findings during implementation

| Finding | Resolution |
|---|---|
| Look-alike detection dropped non-Latin homoglyphs instead of folding them (`transfеr` with a Cyrillic е was not matched) | Homoglyph folding added before skeleton comparison; regression test added |
| `docs/api-specification.md` planned `/upstream-servers`, `/discover-tools` and `DELETE` grants | Routes aligned to that contract. Deviations recorded in ADR 0010: proposals readable by all roles, no `/test` endpoint, reason and If-Match required. |
| Existing M6 seeds inserted versions directly | Seeds now set an explicit lifecycle state. A direct insert defaults to `proposed`, which does not execute, by design. |

## Remaining limitations

These are carried in `docs/operations/runbook.md` §7 and ADR 0010:
- administrator memberships are still provisioned out-of-band;
- pre-0009 versions have no digest;
- drift is detected on a schedule, not continuously;
- review flags are heuristics;
- proposals have no retention policy;
- activating a version also enables its tool;
- the `/test` connection endpoint is not implemented.
