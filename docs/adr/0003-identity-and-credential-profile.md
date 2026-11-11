# ADR 0003: Phase 1 identity and credential management

- Status: Accepted for Milestone 3 implementation
- Date: 2026-11-11

## Context

The API and security specifications require separate human-administrator and
agent identities. Administrator authentication is delegated to an external
OIDC provider. Agent credentials must be provisioned by an administrator,
shown once, stored only as verifiers, and checked against live agent and tenant
status on every authenticated request.

The existing database schema has a credential table that supports opaque
secrets, public keys, and external subjects. The first implemented machine
credential profile is an opaque high-entropy bearer secret. OAuth access-token
issuance and MCP-specific authorization remain separate decisions and are not
claimed by this ADR.

## Decisions

1. Administrator bearer tokens are validated against an operator-configured
   issuer, audience, JWKS URL, expiry, not-before, issued-at, subject, and the
   single permitted signing algorithm `RS256`.
2. JWKS URLs and issuer configuration are deployment configuration, never
   caller-controlled input. JWKS responses are cached for five minutes.
3. An administrator identity is mapped to the existing `admin_users` row by
   the exact composite external subject string `issuer|subject`. The matching
   administrator must already be provisioned and active.
4. An administrator selects tenant context with `X-Organization-ID`; this is
   only a selector. The gateway independently verifies an active membership
   and active organization.
5. The first owner is provisioned out-of-band using the explicit bootstrap
   CLI. There is no public organization or owner self-registration endpoint.
6. Agent credentials use `asg_live_<credential-uuid>.<random-secret>`, where
   the random secret is 256 bits from the operating-system CSPRNG. The
   database stores SHA-256 verifiers and a non-reversible fingerprint only.
   SHA-256 is appropriate here because the secret is uniformly random and
   high entropy; this is not a human-password hashing scheme.
7. Credential secrets are returned only at issuance/rotation and responses
   are marked `Cache-Control: no-store, private`.
8. Credential authentication checks credential, agent, and organization
   status and expiry against PostgreSQL on every request. It never trusts
   caller-supplied agent or organization IDs.
9. Rotation supports a bounded overlap. Migration `0007` adds `revokes_at`;
   credentials are rejected at or after that deadline even if a background
   cleanup has not yet changed their status.
10. Security-sensitive control-plane mutations append an audit event in the
    same database transaction as the mutation. Secret material is excluded.

## Fail-closed behaviour

If OIDC issuer, audience, or JWKS URL is not configured, administrator
control-plane requests return `503 ADMIN_IDENTITY_PROVIDER_NOT_CONFIGURED`.
No development header or unsigned-token bypass is provided.

## Consequences and remaining decisions

- Deployments must configure a trusted OIDC issuer, audience, and JWKS URL
  and provision an owner using the bootstrap CLI before using control-plane
  routes.
- Only `RS256` is accepted in this initial profile. Supporting additional
  algorithms requires a separate security review and configuration change.
- Agent opaque credentials are an initial machine-authentication profile;
  OAuth grant/token issuance and MCP authorization interoperability remain
  open for a later ADR.
- Scheduled credential cleanup is operational hygiene; enforcement does not
  depend on it because authentication checks `revokes_at` live.
