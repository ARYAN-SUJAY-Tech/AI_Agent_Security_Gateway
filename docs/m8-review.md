# Milestone 8 release evidence: upstream secrets and production connectivity

- Scope: WP8.1 (secret provider) and WP8.2 (production connectivity).
- Baseline: `main` at `ea65d65`.
- Design: [ADR 0011](adr/0011-upstream-secrets-and-production-connectivity.md).

## Acceptance criteria

| Criterion (build spec) | Evidence |
|---|---|
| Store references only; development adapter refused in production; one real adapter | `upstream_credentials` holds references. `test_secret_settings_are_validated` (development refused in staging and production). Vault KV v2 adapter: `test_vault_*` (fake API) and `test_vault_integration.py` (real Vault 1.20 dev server). |
| Credential bound to organization, upstream and exact destination; injected just before send | `test_resolver_refuses_unsafe_bindings` (destination, tenant, provider), `test_endpoint_change_revokes_the_binding`, `test_credential_is_injected_and_never_leaks` |
| Rotation, revocation, bounded caching, redaction | `test_cache_ttl_bound_and_invalidation`, `test_cache_serves_until_invalidated`, `test_revocation_applies_to_the_next_call`, `test_real_vault_resolution_rotation_and_errors`, `test_bindings_are_immutable_in_the_database` |
| OAuth upstreams: tokens issued for that upstream's audience; never pass through | `test_oauth_client_credentials_flow` (basic and post; `resource` and `scope`; token cached), `test_oauth_failures_fail_closed` (token endpoint must be allowlisted) |
| Canary-secret tests find no secret in logs, traces, errors, audit rows or API responses | `test_credential_is_injected_and_never_leaks` scans DEBUG logs (JSON and raw record dicts), `audit_events`, `upstream_credentials`, `upstream_servers`, API responses and tool results. **A mutation check** (temporarily logging the headers) made the test fail, proving the scan detects leaks. |
| Revocation applies within the stated cache TTL | Binding revocation applies on the next request (read per call). In-provider value rotation applies within `SECRET_CACHE_TTL_SECONDS`. |
| TLS verification with private-CA support | `UPSTREAM_CA_BUNDLE_FILE` (upstreams and token endpoints), `VAULT_CA_CERT_FILE`; verification is never disabled |
| Pools isolated by organization, upstream and credential | Each invocation builds its own client and pool, with no keep-alive |
| Health checks, circuit breaker, graceful drain | Readiness reports `secret_provider` (`test_secret_provider_outage_fails_closed_without_dispatch` asserts `degraded`). `test_circuit_breaker_*` (unit and pipeline). The container runs `--timeout-graceful-shutdown 30` and Compose `stop_grace_period: 40s` (verified with `docker inspect`). |
| Bypass blocked; proxy or secret-provider outage fails closed | `verify_egress.py` in the rebuilt container: 0 failures. `test_egress_proxy_outage_fails_closed_without_reaching_upstream`, `test_secret_provider_outage_fails_closed_without_dispatch`, `test_vault_unreachable_fails_closed`. |

## Gates (8 December 2026)

| Gate | Result |
|---|---|
| `python scripts/check_dependency_lock.py`; `pip check` | pass (no dependency changes) |
| `ruff check` / `ruff format --check` on `backend scripts deploy dev` | pass (90 files) |
| `mypy backend/app` | pass (68 files) |
| `pytest` without databases | 272 passed, 69 skipped |
| `pytest -ra` with PostgreSQL 17.6 and Vault 1.20 (`ASG_TEST_DATABASE_URL`, `ASG_TEST_VAULT_*`) | **341 passed, 0 skipped** |
| Migrations: 0010 → 0009 → 0008 and back to head | pass; head is `0010_upstream_credentials` |
| Container: build, migrate to 0010, egress verification, readiness | pass (0 egress failures, `/health/ready` 200) |
| `dev/walkthrough.py`, including the credential step | all checks passed |
| gitleaks (git history) | no leaks |
| gitleaks (working tree) | only the git-ignored local `.env` |

## Remaining limitations

- Vault KV v2 is the only production provider; cloud secret managers are
  future adapters.
- Caches and circuit-breaker state are per process.
- There is no connection pooling; each call connects fresh.
- The legacy `credential_secret_ref` column is ignored and still fails closed.
