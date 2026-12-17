# AI Agent Security Gateway

**Control what your AI agents can do with your tools.** A self-hosted gateway
between AI agents and MCP tool servers. Every tool call is authenticated,
authorized per resource and recorded in the audit trail before it runs. The
tools' API keys stay in your Vault, never in the agent.

```
AI agents ──(MCP + agent credential)──► Gateway ──► egress proxy ──► approved MCP servers
                                           │                          (credentials from your Vault)
admins ──(your SSO, web console)─────────► │
                                           └── PostgreSQL (configuration + append-only audit)
```

## Why

Giving an agent a tool usually means giving it an API key and hoping.
Prompt injection, a tool definition that changes silently ("rug pull"), or one
over-broad key can make an agent read or change data it was never meant to
touch, with nothing to show what happened. The gateway closes those gaps
without tying you to an agent framework.

## What you get

- **Per-agent identity.** Agents authenticate with their own revocable
  credentials. Inbound credentials are never forwarded to tools.
- **Per-resource authorization.** Grants name a tool and the resources it may
  touch: either listed IDs, or a namespace such as `customers/acme`. Default
  deny, and an explicit deny always wins. Every call is checked again.
- **Audit before execution.** Each decision is committed before the tool
  runs; if the audit write fails, nothing runs. Search by correlation ID, or
  export NDJSON to your SIEM.
- **Tool governance.**
  - Discovered tools are untrusted proposals until an operator approves the
    exact definition, pinned by digest.
  - Descriptions are flagged for injection patterns and look-alike names.
  - Drift is quarantined automatically.
  - High-risk tools require a separate approver.
- **Credentials stay in your Vault.** Bearer, API-key header or OAuth 2.0
  client credentials, bound to one tenant and one exact destination. Agents
  never see them.
- **Enforced egress.** The gateway can reach only approved destinations,
  enforced at the network layer by a dedicated proxy.
- **Multi-tenant teams.** Owners, admins, operators and auditors, with SSO
  through your OIDC provider (Okta, Entra ID, Auth0, Keycloak and others).
- **Web console** at `/admin`, alongside a complete REST API.
- **Framework-independent.** Any MCP client that supports Streamable HTTP and
  a bearer token works.

## Get started

| | |
|---|---|
| **Try it on your laptop** (built-in test identity provider and mock tools) | [dev/README.md](dev/README.md) |
| **Deploy on a server** (Docker Compose, automatic HTTPS) | [docs/getting-started.md](docs/getting-started.md) |
| **Deploy on Kubernetes** (Helm, NetworkPolicy, signed images) | [docs/deploy-kubernetes.md](docs/deploy-kubernetes.md) |
| **Set up the admin console** with your SSO | [docs/admin-ui.md](docs/admin-ui.md) |

On a server, in short:

```bash
git clone https://github.com/ARYAN-SUJAY-Tech/AI_Agent_Security_Gateway.git asg && cd asg
cp .env.example .env            # set POSTGRES_PASSWORD, APP_ENV, MCP_CURSOR_SECRET, your domain
docker compose -f compose.yaml -f compose.tls.yaml up -d --build
```

Connect an agent with any MCP client:

```python
http = httpx2.AsyncClient(headers={"Authorization": "Bearer asg_live_..."})
async with http, Client(streamable_http_client("https://gateway.acme.example/mcp/", http_client=http)) as client:
    tools = await client.list_tools()      # only the tools this agent is granted
```

## Documentation

- Operating it:
  - [Getting started](docs/getting-started.md)
  - [Configuration reference](docs/configuration.md)
  - [Operator runbook](docs/operations/runbook.md), including known
    limitations
  - [Control plane: onboarding tools](docs/control-plane.md)
- Design:
  - [Security model](docs/security-model.md)
  - [Architecture decisions](docs/adr/)
  - [All documentation](docs/README.md)
- Contributing: [Development notes](docs/development.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)

## Licensing

Source-available under the [AI Agent Security Gateway License](LICENSE):

| | Free (Community) | Commercial license |
|---|---|---|
| Evaluation, development, testing | ✓ unlimited | ✓ |
| Production | 1 organization, up to 10 active agents | Unlimited, per the agreement |
| Offering it to third parties as a hosted service | ✗ | By agreement |

**Commercial licenses, pricing and questions:**
[aryan.sujay.office@gmail.com](mailto:aryan.sujay.office@gmail.com).
Please include your company name and roughly how many agents and
organizations you need.

## Security

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
Release images are signed with Sigstore cosign and carry an SBOM and build
provenance.
