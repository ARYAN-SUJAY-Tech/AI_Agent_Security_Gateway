# Admin console

The gateway serves a web console at `https://<gateway host>/admin`. It does
everything the control-plane API does:
- register and enable upstreams and bind their credentials;
- review discovered tools, and approve, activate or roll back versions;
- manage agents, credentials and grants;
- search and export the audit trail;
- chart decisions over time, and print or download a report;
- manage the team.

The console is a client of the same API. Every action is authorized again by
the gateway, with the signed-in person's role in the selected organization.
Hidden buttons are a convenience, not the control. Design: [ADR 0012](adr/0012-admin-web-ui.md).

## Reports

**Reports** charts the decisions in the audit trail for the last 24 hours, 7, 30
or 90 days:
- **allowed**: the call was permitted;
- **blocked**: a rule or a missing grant refused it;
- **held for review**: the tool changed after approval, so calls wait for a
  person to review it.

Agents and tools list the 10 with the most requests. Days are UTC days. To
share a report, choose **Print or save as PDF**, or **Download CSV** for the
figures per day. For the individual events, export them from **Audit**.

## Built-in accounts (no identity provider)

Set `ADMIN_LOGIN=local`, which `setup.sh` does for you, and create the first
owner with `python -m app.cli.local_admin create-owner`
([Getting started, section 4](getting-started.md#4-create-the-first-owner-and-your-team)).
People then sign in at `/admin` with their email and password, and none of the
settings below apply.

- Passwords have 12 to 128 characters. A new or reset account gets a temporary
  password, which must be changed at the first sign-in.
- A session lasts `ADMIN_SESSION_HOURS` (8 by default). Signing out, or changing
  the password, ends it on the server.
- Five wrong passwords lock the account for 1 minute, and longer each time, up
  to 15 minutes.
- There is no MFA. If you need it, use your identity provider.

To move from built-in accounts to SSO later, set `ADMIN_LOGIN=oidc` and invite
each person again under their `sub` claim. Built-in accounts and sessions stop
working immediately.

The rest of this page is for signing in with your identity provider
(`ADMIN_LOGIN=oidc`).

## 1. How sign-in works

The console signs people in with your identity provider using the OAuth 2.0
Authorization Code flow with PKCE, as a **public client** (no client secret).
The token stays in the browser tab's `sessionStorage` and is sent to the API
as a bearer token. Closing the tab signs the person out. When the token
expires, they sign in again.

You need:
1. The API's OIDC settings from [Getting started, section 3](getting-started.md#connect-your-identity-provider-oidc)
   (`ADMIN_OIDC_ISSUER`, `ADMIN_OIDC_AUDIENCE`, `ADMIN_OIDC_JWKS_URL`).
2. **One more application in your identity provider**: a single-page app
   (SPA) or public client, with:
   - redirect URI `https://<gateway host>/admin/callback`;
   - sign-out redirect URI `https://<gateway host>/admin/`;
   - allowed web origin (CORS) `https://<gateway host>`;
   - PKCE (S256) required.
3. Its client ID in `ADMIN_UI_CLIENT_ID`.

The token the console sends must pass the same checks as any API call. Its
`iss` must equal `ADMIN_OIDC_ISSUER` and its `aud` must equal
`ADMIN_OIDC_AUDIENCE`. Each person must also be a member of the organization
(`POST /api/v1/memberships`, or the Team page) under their `sub` claim.

## 2. Settings

| Setting (env / Helm `adminUi.*`) | Default | Meaning |
|---|---|---|
| `ADMIN_UI_CLIENT_ID` / `clientId` | unset | The SPA client ID. The console is off until this is set. |
| `ADMIN_UI_AUTHORITY` / `authority` | `ADMIN_OIDC_ISSUER` | The OIDC issuer the browser signs in with, if it differs from the API issuer. |
| `ADMIN_UI_SCOPES` / `scopes` | `openid profile email` | Scopes to request. Add your API scope where the provider needs one (Entra ID, Okta custom scopes). |
| `ADMIN_UI_TOKEN` / `token` | `access_token` | Which token to send: `access_token`, or `id_token` (see below). |
| `ADMIN_UI_EXTRA_AUTH_PARAMS` / `extraAuthParams` | `{}` | Extra authorization parameters as JSON, for example `{"audience": "https://asg.acme.example"}` for Auth0. |
| `ADMIN_UI_CONNECT_SOURCES` / `connectSources` | `[]` | Extra origins the browser may call, as a JSON list, if the provider's token or key endpoints are on a different host from the issuer. |

**`access_token` or `id_token`?** Use `access_token` when your provider
issues JWT access tokens whose audience is the gateway API. Okta, Entra ID,
Auth0 and Keycloak all do. Use `id_token` only when access tokens are opaque
or meant for another API. The ID token's audience is the SPA client ID, so
then `ADMIN_OIDC_AUDIENCE` must equal `ADMIN_UI_CLIENT_ID`.

The console's Content Security Policy only allows connections to the gateway
and the identity provider's origins. If sign-in fails, open the browser
console: a CSP error names the origin that needs to go in
`ADMIN_UI_CONNECT_SOURCES`.

## 3. Provider setup

Always confirm the values in your provider's
`/.well-known/openid-configuration`.

### Okta

1. **Applications → Create App Integration → OIDC → Single-Page Application.**
   - Grant type: Authorization Code.
   - Sign-in redirect URI: `https://<host>/admin/callback`.
   - Sign-out redirect URI: `https://<host>/admin/`.
2. **Security → API → Trusted Origins:** add `https://<host>` with CORS.
3. Use a custom authorization server such as `default`:
   - `ADMIN_OIDC_ISSUER=https://<domain>/oauth2/default`;
   - `ADMIN_OIDC_AUDIENCE=api://default`, or the server's audience.
4. `ADMIN_UI_CLIENT_ID=<client id>`.

### Microsoft Entra ID

1. Register the **API** application: **Expose an API**, then add a scope, for
   example `api://<api-app-id>/gateway.admin`. In its manifest, set
   `"accessTokenAcceptedVersion": 2` so it issues v2 tokens.
2. Register the **console** application.
   - **Authentication → Add a platform → Single-page application**, with
     redirect URI `https://<host>/admin/callback`.
   - **API permissions:** add the scope from step 1 and grant consent.
3. Settings:
   - `ADMIN_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0`
   - `ADMIN_OIDC_AUDIENCE=<api-app client ID>` (v2 tokens carry the GUID)
   - `ADMIN_UI_CLIENT_ID=<console app client ID>`
   - `ADMIN_UI_SCOPES=openid profile email api://<api-app-id>/gateway.admin`

The SPA platform type is required: Entra ID allows browser token requests
only for redirect URIs registered as SPA.

### Auth0

1. **Applications → Create → Single Page Web Applications.**
   - Allowed Callback URLs: `https://<host>/admin/callback`.
   - Allowed Logout URLs: `https://<host>/admin/`.
   - Allowed Web Origins: `https://<host>`.
2. **APIs → Create API** with an identifier, for example
   `https://asg.acme.example`, and RS256 signing.
3. Settings:
   - `ADMIN_OIDC_ISSUER=https://<tenant>.auth0.com/` (keep the trailing slash)
   - `ADMIN_OIDC_AUDIENCE=https://asg.acme.example`
   - `ADMIN_UI_CLIENT_ID=<client id>`
   - `ADMIN_UI_EXTRA_AUTH_PARAMS={"audience":"https://asg.acme.example"}`

Without the `audience` parameter, Auth0 returns an opaque access token and
every API call is rejected.

### Keycloak

1. **Clients → Create client** (OpenID Connect).
   - Client authentication: **off** (public client).
   - Standard flow: on.
   - Valid redirect URIs: `https://<host>/admin/callback`.
   - Valid post-logout redirect URIs: `https://<host>/admin/`.
   - Web origins: `https://<host>`.
   - Advanced: set **Proof Key for Code Exchange Code Challenge Method** to `S256`.
2. Put the gateway audience in the access token: in the client's dedicated
   scope, add an **Audience** mapper with included custom audience `asg`.
3. Settings:
   - `ADMIN_OIDC_ISSUER=https://<host>/realms/<realm>`
   - `ADMIN_OIDC_AUDIENCE=asg`
   - `ADMIN_UI_CLIENT_ID=<client id>`

### Google Workspace

Google requires a client secret for web-application clients, even with PKCE,
so a browser-only console can't sign in with Google directly. Broker Google
through Keycloak or Auth0 (both support Google as an upstream identity
provider), and configure the console against that broker.

## 4. Compose and Helm

Compose (`.env`):

```bash
ADMIN_UI_CLIENT_ID=0oa1example
# ADMIN_UI_SCOPES=openid profile email api://.../gateway.admin
# ADMIN_UI_EXTRA_AUTH_PARAMS={"audience":"https://asg.acme.example"}
```

Helm (`values.yaml`):

```yaml
adminUi:
  clientId: 0oa1example
  # scopes: "openid profile email api://.../gateway.admin"
  # extraAuthParams: {audience: "https://asg.acme.example"}
```

Then open `https://<host>/admin`. The console is served by the gateway, so it
needs no separate container, port or ingress rule.

## 5. Troubleshooting

| Symptom | Cause |
|---|---|
| "Admin console not configured" | `ADMIN_UI_CLIENT_ID` is unset, or there is no authority (`ADMIN_UI_AUTHORITY` or `ADMIN_OIDC_ISSUER`). |
| The provider reports an invalid redirect URI | The redirect URI in the provider must be exactly `https://<host>/admin/callback`. |
| The provider sign-in succeeds, then "Sign-in problem" | The token's `iss` or `aud` doesn't match `ADMIN_OIDC_*`, or the person was never invited. Decode it and compare (Auth0: check the `audience` parameter; Entra ID: check `accessTokenAcceptedVersion`). |
| "No organization" | Add the person's `sub` claim as a membership (Team page, or `POST /api/v1/memberships`). |
| "Wrong email or password, or too many attempts" with the right password | The account may be locked after repeated failures: wait 15 minutes, or run `local_admin reset-password`. Expired temporary passwords also need a reset. |
| A CSP error in the browser console | Add the blocked origin to `ADMIN_UI_CONNECT_SOURCES`. |
| `/admin` returns `ADMIN_UI_NOT_BUILT` | You are running from source without a build: run `npm ci && npm run build` in `admin-ui/`. The release image includes the build. |

## 6. Security notes

- Content Security Policy: only the gateway's own scripts and styles are
  allowed, with no inline code and no `eval`. The console can't be framed,
  and it may connect only to the gateway and your identity provider.
- Tool descriptions, schemas and arguments come from upstreams and agents, so
  they are untrusted. The console always shows them as plain text in a block
  marked *untrusted*. Review the digest before you approve.
- Agent credentials are shown once, when created. The gateway stores only a
  hash.
- The console holds no secrets. With SSO the gateway stores no sessions; with
  built-in accounts it stores only a digest of each session token. Disabling
  someone's membership cuts off their console access on their next request.
