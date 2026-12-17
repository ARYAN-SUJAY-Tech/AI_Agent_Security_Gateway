# ADR 0012: Admin web UI

- Status: Accepted
- Date: 11 December 2026
- Work package: M10A (administrator console)

## Context

Until release 0.8, every control-plane task needed `curl` and a bearer
token. That works for engineers, but the people who approve tools and read
the audit trail are often security reviewers and auditors, not API users. A
customer evaluating the product expects a console.

The console must not weaken the control plane. It is a new client of the
same API, so the API stays the only place where security decisions are made
(I-2, I-3). Tool definitions, arguments and results shown in the console are
untrusted (I-7). The product is self-hosted, so the console must add no new
service to deploy, no new secret, and no session store.

## Decision

### Shape

- **A static single-page app served by the gateway itself** at `/admin`.
  - React 19 + TypeScript + Vite, in `admin-ui/`.
  - It is built in a Node stage of the `Dockerfile` and copied into the image
    at `/srv/asg/admin-ui`. There is no extra container, port or ingress rule.
  - Same origin as the API, so it needs no CORS configuration.
- The UI is optional. It is enabled when `ADMIN_UI_CLIENT_ID` is set; without
  it, `/admin/config.json` returns `503 ADMIN_UI_NOT_CONFIGURED` and the API
  works as before.

### Sign-in

- **OIDC Authorization Code flow with PKCE (S256), public client**, using
  `oidc-client-ts`. The gateway never sees a client secret and stores no
  sessions.
- The browser sends the token as `Authorization: Bearer`. No cookies are used,
  so the API is not exposed to CSRF.
- Tokens are kept in `sessionStorage`: they disappear when the tab closes and
  aren't shared between tabs. There is no silent renew and no refresh token in
  the browser; when the token expires, the user signs in again.
- `ADMIN_UI_TOKEN` selects which token is sent:
  - `access_token` (default), for IdPs that issue JWT access tokens for an
    API: Okta, Entra ID, Auth0, Keycloak.
  - `id_token`, for IdPs whose access tokens are opaque or not meant for this
    API. `ADMIN_OIDC_AUDIENCE` must then equal the UI client ID.
- The API validates the token exactly as before (issuer, audience, RS256,
  JWKS) and checks membership on every request. The UI's role checks only
  hide buttons; the API enforces every rule again.
- Google is not supported directly: Google requires a client secret for
  web-application clients, even with PKCE, so a pure browser client can't use
  it. Customers on Google Workspace broker it through Keycloak or Auth0.

### Browser hardening

- Strict Content Security Policy on every `/admin` response:
  `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'
  <IdP origins>; frame-ancestors 'none'; base-uri 'none'; form-action 'self';
  object-src 'none'`. There is no `'unsafe-inline'` and no `'unsafe-eval'`.
  - The build has no inline scripts or styles; CI fails if one appears.
  - The IdP origins come from `ADMIN_UI_AUTHORITY` (or `ADMIN_OIDC_ISSUER`)
    plus `ADMIN_UI_CONNECT_SOURCES`.
- `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy: same-origin` and a restrictive
  `Permissions-Policy`.
- Untrusted content (descriptions, schemas, arguments) is rendered only as
  text inside a block labelled *untrusted*. React escapes it, and the code
  uses no `dangerouslySetInnerHTML`.
- Hashed assets are cached as immutable; `index.html` is `no-cache`, so an
  upgrade takes effect on the next load.
- File serving resolves paths and refuses anything outside the build
  directory.

### What the console covers

Overview, upstreams (register, enable, disable, revoke, discover,
credentials), proposals (diff, flags, reject, propose a version), tools
(approve against the reviewed digest, activate, roll back, revoke, dry run),
agents (credentials shown once, grants), the audit trail (filters,
correlation search, NDJSON export) and the team. Every change that needs a
reason or an `If-Match` in the API needs the same in the UI.

## Consequences

- One more build toolchain (Node) in the image build and in CI. Runtime stays
  Python only.
- The Node dependency tree is a supply-chain surface: the lock file is
  committed, `npm ci` is used, and CI runs `npm audit --audit-level=high`.
- Each customer must create one more application in their IdP (a public SPA
  client). `docs/admin-ui.md` gives the steps per provider.
- Browser end-to-end tests (Playwright) run in CI against the development
  stack. They check that each role sees and can do only what the API allows,
  that another tenant's records are invisible, and that the CSP produces no
  violations.

## Alternatives rejected

- **Server-side sessions (backend-for-frontend).** It keeps tokens out of the
  browser, but it needs a client secret, a session store and CSRF defences,
  which means more to deploy and more to get wrong. A strict CSP plus
  short-lived tokens in `sessionStorage` is an acceptable risk for an
  internal admin console, and we can revisit this if a customer requires it.
- **A separate UI container.** It adds deployment, CORS and versioning
  problems, with no security benefit.
- **A server-rendered UI.** It would tie the console to the API process's
  templates and still need sessions.
