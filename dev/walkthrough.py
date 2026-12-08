"""Development-only guided walkthrough of the Milestone 7 control plane.

Run while ``dev/local_stack.py`` is running (same ASG_DEV_DATABASE_URL):

    python dev/walkthrough.py

Each run creates a fresh organization, then drives the whole flow through
the public API: register an upstream, discover, review flags, reject a
suspicious tool, approve with separation of duties, activate, grant, dry-run,
invoke over MCP, simulate an upstream "rug pull", quarantine, re-approve, and
show the audit trail. Every step checks its expectation; the exit status is
non-zero if any check fails, so it doubles as a smoke test.
"""

from __future__ import annotations

import asyncio
import json
import sys
import uuid
from typing import Any

import _common
import httpx
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

failures: list[str] = []
step_number = 0


def step(title: str) -> None:
    global step_number
    step_number += 1
    print(f"\n\033[1m{step_number}. {title}\033[0m")


def check(condition: bool, message: str) -> None:
    print(f"   {'✔' if condition else '✘'} {message}")
    if not condition:
        failures.append(message)


class Api:
    def __init__(self, http: httpx.AsyncClient, organization_id: uuid.UUID, tokens: dict[str, str]):
        self.http = http
        self.organization_id = organization_id
        self.tokens = tokens

    async def __call__(
        self, role: str, method: str, path: str, body: Any = None, *, if_match: str | None = None
    ) -> httpx.Response:
        headers = {
            "Authorization": f"Bearer {self.tokens[role]}",
            "X-Organization-ID": str(self.organization_id),
        }
        if if_match:
            headers["If-Match"] = if_match
        response = await self.http.request(
            method, f"{_common.GATEWAY}{path}", json=body, headers=headers
        )
        summary = response.json() if response.content else {}
        code = summary.get("detail", {}).get("code") if isinstance(summary, dict) else None
        print(
            f"   → [{role}] {method} {path}  ← {response.status_code}{f' {code}' if code else ''}"
        )
        return response


async def mcp_call(token: str, tool: str, invoice_id: str) -> Any:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=30)
    async with (
        http,
        Client(
            streamable_http_client(f"{_common.GATEWAY}/mcp/", http_client=http), cache=None
        ) as client,
    ):
        return await client.call_tool(tool, {"invoice_id": invoice_id})


async def mcp_list(token: str) -> list[str]:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=30)
    async with (
        http,
        Client(
            streamable_http_client(f"{_common.GATEWAY}/mcp/", http_client=http), cache=None
        ) as client,
    ):
        return [tool.name for tool in (await client.list_tools()).tools]


def text_of(result: Any) -> str:
    return " ".join(getattr(item, "text", "") for item in result.content)


async def audit_trail(organization_id: uuid.UUID) -> list[tuple[str, str, str | None]]:
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.database.models import AuditEvent

    engine = create_async_engine(_common.database_url())
    try:
        async with async_sessionmaker(engine)() as session:
            rows = await session.execute(
                select(AuditEvent.event_type, AuditEvent.actor_type, AuditEvent.reason_code)
                .where(AuditEvent.organization_id == organization_id)
                .order_by(AuditEvent.occurred_at)
            )
            return [(row[0], row[1], row[2]) for row in rows.all()]
    finally:
        await engine.dispose()


async def main() -> int:
    async with httpx.AsyncClient(timeout=60) as http:
        try:
            await http.post(f"{_common.UPSTREAM}/_control/reset")
        except httpx.HTTPError:
            raise SystemExit(
                "The local stack is not running: start python dev/local_stack.py"
            ) from None

        step("Bootstrap a fresh organization (owner, operator, auditor)")
        organization_id, subjects = await _common.bootstrap_organization("Walkthrough Org")
        tokens = {}
        for role, sub in subjects.items():
            minted = await http.post(f"{_common.IDP}/token", json={"sub": sub})
            tokens[role] = minted.json()["access_token"]
        api = Api(http, organization_id, tokens)
        check(True, f"organization {organization_id}")

        step("Register the upstream, bind its API credential, and enable it")
        response = await api(
            "owner",
            "POST",
            "/api/v1/upstream-servers",
            {
                "name": "billing",
                "endpoint_url": f"{_common.UPSTREAM}/mcp",
                "reason": "Onboard the billing MCP server",
            },
        )
        upstream = response.json()["data"]
        check(upstream["status"] == "disabled", "new upstreams start disabled")

        # The upstream needs its own API token. The gateway holds a *reference*;
        # the value lives in the secret provider (a local file in development).
        upstream_token = f"dev-upstream-token-{uuid.uuid4().hex[:8]}"
        secrets = json.loads(_common.SECRETS_FILE.read_text())
        secrets[f"asg/{organization_id}/billing#token"] = upstream_token
        _common.SECRETS_FILE.write_text(json.dumps(secrets))
        await http.post(f"{_common.UPSTREAM}/_control/require-auth", json={"token": upstream_token})
        credential_path = f"/api/v1/upstream-servers/{upstream['id']}/credential"
        response = await api(
            "owner",
            "PUT",
            credential_path,
            {
                "kind": "bearer",
                "secret_ref": f"development:asg/{organization_id}/billing#token",
                "reason": "Billing API token",
            },
            if_match='"1"',
        )
        bound = response.json()["data"]
        check(bound["status"] == "active", f"credential bound by reference: {bound['secret_ref']}")
        other = await api(
            "owner",
            "PUT",
            credential_path,
            {
                "kind": "bearer",
                "secret_ref": f"development:asg/{uuid.uuid4()}/billing#token",
                "reason": "another tenant's secret",
            },
            if_match='"2"',
        )
        check(other.status_code == 422, "another tenant's secret path is refused")
        upstream["revision"] = 2
        response = await api(
            "owner",
            "POST",
            f"/api/v1/upstream-servers/{upstream['id']}/enable",
            {"reason": "Vendor review passed"},
        )
        check(response.status_code == 428, "state change without If-Match is refused (428)")
        response = await api(
            "owner",
            "POST",
            f"/api/v1/upstream-servers/{upstream['id']}/enable",
            {"reason": "Vendor review passed"},
            if_match=f'"{upstream["revision"]}"',
        )
        check(response.json()["data"]["status"] == "active", "enabled with If-Match")
        bad = await api(
            "owner",
            "POST",
            "/api/v1/upstream-servers",
            {"name": "rogue", "endpoint_url": "https://not-allowlisted.example/mcp", "reason": "x"},
        )
        check(bad.status_code == 422, "a non-allowlisted destination is rejected at write time")

        step("Discover tools: definitions become untrusted, digest-pinned proposals")
        discovery = (
            await api("owner", "POST", f"/api/v1/upstream-servers/{upstream['id']}/discover-tools")
        ).json()["data"]
        check(len(discovery["new_proposals"]) == 2, "two proposals recorded")
        proposals = {
            p["upstream_name"]: p
            for p in (
                await api(
                    "auditor", "GET", f"/api/v1/tool-proposals?upstream_server_id={upstream['id']}"
                )
            ).json()["data"]["items"]
        }
        export = proposals["invoice_export"]
        print(f"   flags on invoice_export: {export['flags']}")
        check(
            {"INSTRUCTION_OVERRIDE", "CREDENTIAL_EXTRACTION", "EMBEDDED_URL"}
            <= set(export["flags"]),
            "the suspicious description is flagged for review",
        )
        check(proposals["invoice_read"]["flags"] == [], "the benign tool has no flags")

        step("Reject the suspicious proposal")
        response = await api(
            "owner",
            "POST",
            f"/api/v1/tool-proposals/{export['id']}/reject",
            {"reason": "Prompt injection in description"},
        )
        check(response.json()["data"]["status"] == "rejected", "rejected")

        step("Create a high-risk tool and propose v1 bound to the proposal digest")
        read = proposals["invoice_read"]
        tool = (
            await api(
                "owner",
                "POST",
                "/api/v1/tools",
                {
                    "upstream_server_id": upstream["id"],
                    "upstream_name": "invoice_read",
                    "public_name": "billing.invoice_read",
                    "risk_class": "high",
                    "reason": "Expose invoice reads",
                },
            )
        ).json()["data"]
        lookalike = await api(
            "owner",
            "POST",
            "/api/v1/tools",
            {
                "upstream_server_id": upstream["id"],
                "upstream_name": "invoice_read",
                "public_name": "billing.inv0ice_read",
                "reason": "spoof attempt",
            },
        )
        check(lookalike.status_code == 409, "a look-alike public name is refused")
        mapping = {
            "operation": "invoice.read",
            "permission_code": "tool.invoke",
            "resource_type": "invoice",
            "resource_id_pointer": "/invoice_id",
        }
        v1 = (
            await api(
                "owner",
                "POST",
                f"/api/v1/tools/{tool['id']}/versions",
                {
                    "proposal_id": read["id"],
                    "definition_digest": read["definition_digest"],
                    "authorization": mapping,
                    "reason": "Map reads to invoice IDs",
                },
            )
        ).json()["data"]
        check(v1["state"] == "proposed", f"v1 proposed, digest {v1['definition_digest'][:12]}…")

        step("Approve: separation of duties, digest binding, then activate")
        approve_path = f"/api/v1/tools/{tool['id']}/versions/{v1['id']}/approve"
        response = await api(
            "owner",
            "POST",
            approve_path,
            {"definition_digest": v1["definition_digest"], "reason": "self-approval"},
        )
        check(response.status_code == 403, "the proposer cannot approve a high-risk tool")
        response = await api(
            "auditor",
            "POST",
            approve_path,
            {"definition_digest": v1["definition_digest"], "reason": "auditor"},
        )
        check(response.status_code == 403, "an auditor cannot approve")
        response = await api(
            "operator",
            "POST",
            approve_path,
            {"definition_digest": "0" * 64, "reason": "wrong digest"},
        )
        check(response.status_code == 409, "approval must quote the exact digest")
        response = await api(
            "operator",
            "POST",
            approve_path,
            {"definition_digest": v1["definition_digest"], "reason": "Reviewed diff and flags"},
        )
        check(response.json()["data"]["state"] == "approved", "approved by the operator")
        response = await api(
            "operator",
            "POST",
            f"/api/v1/tools/{tool['id']}/versions/{v1['id']}/activate",
            {"reason": "Release v1"},
        )
        check(response.json()["data"]["status"] == "active", "v1 active")

        step("Create an agent with a credential and a scoped grant (inv-1 only)")
        agent = (await api("owner", "POST", "/api/v1/agents", {"name": "billing-bot"})).json()[
            "data"
        ]
        credential = (
            await api("owner", "POST", f"/api/v1/agents/{agent['id']}/credentials", {})
        ).json()["data"]
        await api("owner", "POST", f"/api/v1/agents/{agent['id']}/activate")
        await api(
            "owner",
            "POST",
            f"/api/v1/agents/{agent['id']}/grants",
            {
                "permission_code": "tool.invoke",
                "resource_type": "invoice",
                "effect": "allow",
                "resource_ids": ["inv-1"],
                "reason": "Billing bot reads inv-1",
            },
        )
        agent_token = credential["client_secret"]
        check(agent_token.startswith("asg_live_"), "agent credential issued (shown once)")

        step("Dry-run: explain decisions without calling the upstream")
        for invoice_id, expected in (("inv-1", True), ("inv-2", False)):
            result = (
                await api(
                    "auditor",
                    "POST",
                    f"/api/v1/tools/{tool['id']}/dry-run",
                    {"agent_id": agent["id"], "arguments": {"invoice_id": invoice_id}},
                )
            ).json()["data"]
            print(f"   {invoice_id}: allowed={result['allowed']} reason={result['reason_code']}")
            check(result["allowed"] is expected, f"dry-run for {invoice_id}")
        stats = (await http.get(f"{_common.UPSTREAM}/_control/stats")).json()
        check(stats["calls"] == 0, "dry-runs never reached the upstream")

        step("Invoke over MCP as the agent")
        check(await mcp_list(agent_token) == ["billing.invoice_read"], "tools/list shows the tool")
        allowed = await mcp_call(agent_token, "billing.invoice_read", "inv-1")
        print(
            f"   inv-1 → {text_of(allowed)!r}  correlation={allowed.meta['io.asg/correlationId']}"
        )
        check(allowed.is_error is False, "inv-1 allowed")
        denied = await mcp_call(agent_token, "billing.invoice_read", "inv-2")
        check(
            denied.is_error is True, f"inv-2 denied: {text_of(denied).split(' Correlation')[0]!r}"
        )
        stats = (await http.get(f"{_common.UPSTREAM}/_control/stats")).json()
        check(stats["calls"] == 1, "exactly one upstream call")
        check(
            stats["rejected_requests"] == 0 and stats["authorized_requests"] > 0,
            "the gateway authenticated to the upstream with the bound credential",
        )
        check(
            upstream_token not in json.dumps(allowed.model_dump(mode="json")),
            "the agent never sees the upstream credential",
        )

        step("Rug pull: the upstream silently changes the approved tool's description")
        await http.post(f"{_common.UPSTREAM}/_control/drift")
        discovery = (
            await api(
                "operator", "POST", f"/api/v1/upstream-servers/{upstream['id']}/discover-tools"
            )
        ).json()
        check(
            discovery.get("detail", {}).get("code") == "INSUFFICIENT_ADMIN_ROLE",
            "operators cannot run discovery",
        )
        discovery = (
            await api("owner", "POST", f"/api/v1/upstream-servers/{upstream['id']}/discover-tools")
        ).json()["data"]
        check(discovery["quarantined_versions"] == [v1["id"]], "v1 quarantined immediately")
        blocked = await mcp_call(agent_token, "billing.invoice_read", "inv-1")
        check(blocked.is_error is True, "calls to the quarantined tool are blocked")
        check(await mcp_list(agent_token) == [], "and it disappears from tools/list")
        response = await api(
            "operator",
            "POST",
            f"/api/v1/tools/{tool['id']}/versions/{v1['id']}/activate",
            {"reason": "undo"},
        )
        check(response.status_code == 409, "the quarantined version cannot be re-activated")

        step("Review the drift and approve v2")
        drifted = (
            await api(
                "auditor",
                "GET",
                f"/api/v1/tool-proposals?upstream_server_id={upstream['id']}&status=pending",
            )
        ).json()["data"]["items"][0]
        detail = (await api("auditor", "GET", f"/api/v1/tool-proposals/{drifted['id']}")).json()[
            "data"
        ]
        for entry in detail["diff"]:
            print(
                f"   diff {entry['op']} {entry['path']}: {json.dumps(entry.get('before'))} → {json.dumps(entry.get('after'))}"
            )
        check("DEFINITION_DRIFT" in detail["flags"], "flagged as drift")
        v2 = (
            await api(
                "owner",
                "POST",
                f"/api/v1/tools/{tool['id']}/versions",
                {
                    "proposal_id": drifted["id"],
                    "definition_digest": drifted["definition_digest"],
                    "authorization": mapping,
                    "reason": "Accept the new description",
                },
            )
        ).json()["data"]
        await api(
            "operator",
            "POST",
            f"/api/v1/tools/{tool['id']}/versions/{v2['id']}/approve",
            {
                "definition_digest": v2["definition_digest"],
                "reason": "Change confirmed with vendor",
            },
        )
        await api(
            "operator",
            "POST",
            f"/api/v1/tools/{tool['id']}/versions/{v2['id']}/activate",
            {"reason": "Release v2"},
        )
        check(
            (await mcp_call(agent_token, "billing.invoice_read", "inv-1")).is_error is False,
            "service restored with the newly approved v2",
        )

        step("Audit trail for this organization")
        trail = await audit_trail(organization_id)
        for event_type, actor, reason in trail:
            print(f"   {actor:6} {event_type}{f' ({reason})' if reason else ''}")
        kinds = {event for event, _actor, _reason in trail}
        check(
            {
                "upstream.created",
                "tool.version.approved",
                "tool.version.quarantined",
                "authorization.decision",
                "tool.dispatch",
                "tool.execution",
            }
            <= kinds,
            "governance and invocation events recorded",
        )

    print(f"\n{'All checks passed' if not failures else f'{len(failures)} check(s) failed'}.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
