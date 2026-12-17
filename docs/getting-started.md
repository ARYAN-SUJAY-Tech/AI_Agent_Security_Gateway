# Getting started

For the platform or security engineer deploying the AI Agent Security
Gateway. By the end, an AI agent will call an approved tool through the
gateway, authorized per resource, with a full audit trail, while the tool's
API key stays in your Vault.

> **Just evaluating?** `dev/README.md` runs everything on one machine with a
> built-in test identity provider, in two commands.

## 1. What you deploy

```
AI agent ──(MCP + agent credential)──► Gateway ──► egress proxy ──► approved MCP servers
                                          │                          (with credentials from your Vault)
admins ──(your SSO / OIDC)──────────────► │
                                          └── PostgreSQL (configuration + append-only audit)
```

You need:
- PostgreSQL 15 or later;
- an OIDC identity provider for administrators (Okta, Microsoft Entra ID,
  Keycloak, Auth0 and others);
- optionally, HashiCorp Vault for the API keys of the tools the gateway
  calls.

## 2. Deploy

| Where | How |
|---|---|
| Single server or evaluation | Docker Compose: `cp .env.example .env`, set `POSTGRES_PASSWORD`, then run `docker compose up --build -d`. Add `-f compose.yaml -f compose.vault.yaml` to include an evaluation Vault (section 5). |
| Kubernetes | Helm chart: [deploy-kubernetes.md](deploy-kubernetes.md) |

Then apply the database migrations (Compose: `docker compose exec api alembic
upgrade head`; Helm runs them automatically), and check egress enforcement:

```bash
docker compose exec -T api python - < deploy/egress/verify_egress.py   # every line PASS
```

## 3. Connect your identity provider (administrators)

The gateway validates RS256 tokens issued by your identity provider. Set three
values, as environment variables or Helm `oidc.*`:

| Setting | Meaning |
|---|---|
| `ADMIN_OIDC_ISSUER` | The exact `iss` claim of your tokens |
| `ADMIN_OIDC_AUDIENCE` | The `aud` claim. Create an application or API for the gateway; usually this is its client ID or API identifier. |
| `ADMIN_OIDC_JWKS_URL` | Your provider's signing-key (JWKS) URL |

Common values (confirm them in your provider's console):

| Provider | Issuer | JWKS URL |
|---|---|---|
| Okta (custom authorization server) | `https://<your-domain>/oauth2/<server-id>` | `<issuer>/v1/keys` |
| Microsoft Entra ID (v2 tokens) | `https://login.microsoftonline.com/<tenant-id>/v2.0` | `https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys` |
| Google | `https://accounts.google.com` | `https://www.googleapis.com/oauth2/v3/certs` |
| Keycloak | `https://<host>/realms/<realm>` | `<issuer>/protocol/openid-connect/certs` |
| Auth0 | `https://<tenant>.auth0.com/` | `<issuer>.well-known/jwks.json` |

Your provider's `/.well-known/openid-configuration` document lists the exact
`issuer` and `jwks_uri`. Copy them from there.

**Admin console.** To use the web console at `https://<host>/admin`, also
create a single-page-app client in your provider and set
`ADMIN_UI_CLIENT_ID`. The steps for each provider are in
[admin-ui.md](admin-ui.md). Google can't be used directly by the console;
broker it through Keycloak or Auth0.

## 4. Create the first owner and your team

Run once, from a gateway container. `--issuer` must equal
`ADMIN_OIDC_ISSUER`, and `--subject` must be the owner's `sub` claim:

```bash
docker compose exec api python -m app.cli.bootstrap_organization \
  --name "Acme" --slug acme --issuer "https://idp.example.com/" \
  --subject "<owner sub claim>" --email "owner@acme.example"
```

Call the API with the owner's token:
- send `Authorization: Bearer <token>`;
- send `X-Organization-ID: <organization id>`; `GET /api/v1/me` returns it.

Then invite the rest of the team, from the console's **Team** page or the API:

```http
POST /api/v1/memberships
{"subject": "<sub claim>", "role": "operator", "email": "dev@acme.example", "reason": "Tool approver"}
```

| Role | Can |
|---|---|
| `owner` | Everything, including managing owners and admins |
| `admin` | Register upstreams and tools, propose versions, manage agents, grants and credentials, invite operators and auditors |
| `operator` | Approve, activate and roll back tool versions; disable a tool or upstream in an emergency |
| `auditor` | Read everything and export the audit trail |

The last active owner can't be removed or demoted. Disabling a membership
takes effect on that person's next request.

## 5. Keep tool credentials in Vault

The gateway stores only a *reference* to each secret; agents never see the
value.
- **Your own Vault (production):** follow the runbook section "Upstream
  credentials". In short: a KV v2 mount, a read-only policy on
  `secret/data/asg/*`, and a token file for the gateway.
- **Evaluation Vault (Compose):**
  1. Start it with `docker compose -f compose.yaml -f compose.vault.yaml up --build -d`.
     It initialises itself, stores data persistently and configures the
     gateway.
  2. Store a secret; you are prompted for the value:

     ```bash
     deploy/vault/put-secret.sh asg/<organization-id>/billing token
     ```

  3. Optionally, open the UI at `http://127.0.0.1:8200`. Get the sign-in
     token with `deploy/vault/root-token.sh`.

## 6. Onboard a tool

The full API walkthrough is in [control-plane.md](control-plane.md). The order:
1. `POST /api/v1/upstream-servers`: register the MCP server. Its origin must
   be listed in `UPSTREAM_ALLOWED_DESTINATIONS`.
2. `PUT /api/v1/upstream-servers/{id}/credential`: bind its API key by
   reference, for example `vault:asg/<org>/billing#token`.
3. `POST …/enable`, then `POST …/discover-tools`. Review the proposals' flags
   and diffs.
4. `POST /api/v1/tools`, then `POST /tools/{id}/versions` (an admin
   proposes), then `…/approve` (an operator, quoting the digest), then
   `…/activate`.
5. Create an agent and a credential (`POST /api/v1/agents`,
   `…/credentials`, `…/activate`), then grant it resources
   (`POST /api/v1/agents/{id}/grants`).
6. Check a call before it happens with `POST /api/v1/tools/{id}/dry-run`.

## 7. Connect an AI agent

Agents use the standard MCP Streamable HTTP transport at `https://<gateway>/mcp/`
with the agent credential as a bearer token. Any MCP client that can send a
custom `Authorization` header works. Python example with the official SDK:

```python
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

http = httpx2.AsyncClient(headers={"Authorization": "Bearer asg_live_..."})
async with http, Client(streamable_http_client("https://gateway.example.com/mcp/", http_client=http)) as client:
    tools = await client.list_tools()          # only what this agent may use
    result = await client.call_tool("billing.invoice_read", {"invoice_id": "inv-1"})
    print(result.meta["io.asg/correlationId"])  # look this up in the audit trail
```

Agents see only the tools they are granted. Denied and unknown tools look the
same to them.

## 8. Watch what happens

```http
GET /api/v1/audit-events?correlation_id=<id from a tool result>
GET /api/v1/audit-events?event_type=tool.&outcome=unknown
GET /api/v1/audit-events/export?since=2026-12-01T00:00:00Z     (NDJSON, for your SIEM)
```

Operational alerts are listed in [operations/runbook.md](operations/runbook.md).

## 9. Before go-live

- [ ] `APP_ENV=production`. Startup refuses unsafe settings and tells you
      which one.
- [ ] TLS in front of the gateway. Set `MCP_ALLOWED_HOSTS` and
      `MCP_ALLOWED_ORIGINS` to your real host and origins.
- [ ] `MCP_CURSOR_SECRET` is set (32 characters or more) and identical on
      every replica.
- [ ] Separate database roles: a migration owner, plus a runtime role without
      UPDATE or DELETE on `audit_events`.
- [ ] `verify_egress.py` passes from inside the gateway.
- [ ] Vault policy is read-only on the gateway's path; the token comes from a
      file.
- [ ] Back up PostgreSQL, which holds your configuration and audit trail.
