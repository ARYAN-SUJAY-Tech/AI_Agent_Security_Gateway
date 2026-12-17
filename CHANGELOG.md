# Changelog

All notable changes are listed here. Versions follow
[Semantic Versioning](https://semver.org/). Each section is also the release
note on GitHub.

## [1.0.0] - 2026-12-17

First generally available release.

### Added
- **HTTPS for single-server installs.** `compose.tls.yaml` adds Caddy, which
  obtains and renews certificates automatically.
- **Automatic migrations on Compose.** A one-shot `migrate` service runs
  before the gateway starts, on install and on every upgrade.
- **Run a signed release image with Compose.** Set `ASG_IMAGE`, then
  `docker compose pull && docker compose up -d --no-build`.
- **Production mode on Compose.** `APP_ENV`, `MCP_ALLOWED_HOSTS`,
  `MCP_ALLOWED_ORIGINS` and `GOVERNANCE_SEPARATE_APPROVER` are now set from
  `.env`.
- **External Vault with Compose.** `VAULT_EGRESS=proxy` routes Vault traffic
  through the egress proxy, which allows exactly the `VAULT_ADDR` origin.
- A complete, commented `.env.example`.
- `LICENSE` (source-available: free for evaluation and small production use;
  commercial license above that), `SECURITY.md` and this changelog.

### Fixed
- **MCP host allowlist behind TLS.** `MCP_ALLOWED_HOSTS` entries now match
  with or without the default port. Before, `gateway.example.com:443` (as
  previously documented) rejected every real HTTPS request with
  `421 Invalid Host header`, because clients omit `:443`.

### Changed
- **The release workflow runs the full CI suite before publishing**, and
  creates a GitHub Release with these notes.
- The README is now a product overview; engineering notes moved to
  `docs/development.md`.

### Upgrading from 0.9
- No database changes. On Compose, `docker compose up -d --build` now applies
  migrations itself.
- If you set `MCP_ALLOWED_HOSTS` to `host:443`, it now also matches `host`.
  No action is needed.

## [0.9.0] - 2026-12-17 (not published)

### Added
- Admin web console at `/admin`:
  - onboarding, digest-bound approval and version lifecycle;
  - agents, credentials and grants;
  - audit search and export;
  - team management.
- Console sign-in uses OIDC Authorization Code + PKCE as a public client,
  under a strict CSP (ADR 0012).

## [0.8.0] - 2026-12-09 (not published)

### Added
- Team management API, with anti-escalation rules and last-owner protection.
- Audit search, and NDJSON export for SIEMs.
- Self-bootstrapping evaluation Vault (`compose.vault.yaml`).
- Hardened Helm chart with NetworkPolicy-enforced egress.
- Signed multi-arch release images with SBOM and provenance.

## [0.7.0 and earlier] - 2026

- **M8:** upstream credentials from Vault, bound to tenant and destination; a
  circuit breaker; private CAs.
- **M7:** control plane and tool governance: definition pinning, review
  flags, version lifecycle, drift quarantine.
- **M6:** MCP data plane with bounded responses, enforced egress, and outcome
  semantics.
- **M1–M5:** foundation, schema, agent identity, tenant isolation,
  authorization engine.
