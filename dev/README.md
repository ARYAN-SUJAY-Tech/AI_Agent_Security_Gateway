# Local development stack (development only)

Try the control plane by hand without a real identity provider. Nothing here
is part of the application or its Docker image.

> **Never expose this beyond your machine.** The local issuer mints
> administrator tokens for anyone who asks. Everything binds to `127.0.0.1`,
> and the scripts refuse a non-loopback database.

## Start

```bash
# 1. A disposable database, separate from the Compose one
docker run -d --name asg-dev-pg -e POSTGRES_USER=asg -e POSTGRES_PASSWORD=devpw \
  -e POSTGRES_DB=asg_dev -p 127.0.0.1:55433:5432 postgres:17.6-alpine

# 2. The stack (terminal 1)
source .venv/bin/activate
export ASG_DEV_DATABASE_URL='postgresql+asyncpg://asg:devpw@127.0.0.1:55433/asg_dev'
python dev/local_stack.py
```

`local_stack.py`:
- applies migrations;
- starts three services on loopback:
  - the **gateway** at `http://127.0.0.1:8100`, with API docs at `/docs`;
  - a **local OIDC issuer** at `:9400`;
  - a **mock MCP upstream** at `:9500/mcp`;
- bootstraps an organization with an owner, an operator and an auditor;
- writes `dev/.env.local-stack` (git-ignored, mode 600). The file holds
  `GATEWAY`, `ORG`, `UPSTREAM_ENDPOINT` and one token per role, each valid
  for 1 hour.

**Admin console:** build it once (`docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp
-v $PWD/admin-ui:/app -w /app node:22-alpine sh -c 'npm ci && npm run build'`,
or `npm ci && npm run build` in `admin-ui/` with Node 22), then open
`http://127.0.0.1:8100/admin`. The local issuer shows a page where you pick
the owner, operator or auditor; no password is needed.

To use different ports, set `ASG_DEV_GATEWAY_PORT`, `ASG_DEV_IDP_PORT` and
`ASG_DEV_UPSTREAM_PORT`.

The mock upstream serves two tools:
- `invoice_read` (benign);
- `invoice_export`, whose description contains a prompt-injection attempt.

It also has these control endpoints:
- `POST :9500/_control/drift` changes `invoice_read`'s description, which is
  a "rug pull";
- `POST :9500/_control/reset` undoes the drift and clears the call counter;
- `GET :9500/_control/stats` returns the number of upstream calls.

## Guided walkthrough

```bash
# terminal 2 (same ASG_DEV_DATABASE_URL)
python dev/walkthrough.py
```

It creates a fresh organization each run and drives the whole flow through
the API, printing each request and checking each expectation:
1. register an upstream, bind its API token **by reference** (the mock
   upstream then demands it; another tenant's secret path is refused), and
   enable it (If-Match required);
2. discover tools, see the review flags, and reject the suspicious tool;
3. propose a high-risk tool version: self-approval is refused, and the
   operator approves with the exact digest;
4. activate the version, then create an agent with a scoped grant;
5. dry-run the call, then invoke it over MCP;
6. simulate a rug pull: the version is quarantined and calls are blocked;
7. review the diff, approve v2, and restore service;
8. print the audit trail.

It exits non-zero if any check fails; CI runs it as a smoke test.

## Manual calls with curl

```bash
set -a; source dev/.env.local-stack; set +a
H=(-H "X-Organization-ID: $ORG" -H 'Content-Type: application/json')

# Register an upstream (owner)
curl -s "${H[@]}" -H "Authorization: Bearer $OWNER_TOKEN" -X POST "$GATEWAY/api/v1/upstream-servers" \
  -d "{\"name\":\"billing\",\"endpoint_url\":\"$UPSTREAM_ENDPOINT\",\"reason\":\"try it\"}"

# Enable it: needs If-Match with the ETag ("1" for a new upstream)
curl -s "${H[@]}" -H "Authorization: Bearer $OWNER_TOKEN" -H 'If-Match: "1"' \
  -X POST "$GATEWAY/api/v1/upstream-servers/<id>/enable" -d '{"reason":"go live"}'

# Discover, then review the proposals (any role)
curl -s "${H[@]}" -H "Authorization: Bearer $OWNER_TOKEN" -X POST "$GATEWAY/api/v1/upstream-servers/<id>/discover-tools"
curl -s "${H[@]}" -H "Authorization: Bearer $AUDITOR_TOKEN" "$GATEWAY/api/v1/tool-proposals"
```

The rest of the flow follows `docs/control-plane.md`. Tokens expire after an
hour; to mint a fresh one:

```bash
curl -s -X POST http://127.0.0.1:9400/token -d "{\"sub\":\"$OWNER_SUBJECT\"}"
```

## Stop and clean up

Press Ctrl+C in terminal 1, then run `docker rm -f asg-dev-pg`.
