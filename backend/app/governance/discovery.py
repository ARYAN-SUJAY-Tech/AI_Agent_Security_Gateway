"""Discovery, proposals and drift detection (WP7.2, ADR 0010).

Discovery lists an upstream's tools and records each definition as an
untrusted ``tool_proposals`` row pinned by its canonical digest. Seeing the
same digest again only refreshes ``last_seen_at``; a new digest for a known
upstream tool is drift and creates a new proposal linked to the previous one.

Drift against an *active* pinned version, or an active tool disappearing
from a complete listing, quarantines that version: it stops executing
immediately and can never be re-activated unless the upstream serves the
pinned definition again. Nothing here approves or activates anything.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fastapi import Request
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.auth.principals import AdminPrincipal
from app.core.config import Settings
from app.database.models import (
    Tool,
    ToolProposal,
    ToolVersion,
    UpstreamCredential,
    UpstreamServer,
)
from app.governance.common import add_governance_event
from app.governance.definitions import DefinitionError, canonicalize, collision_flags
from app.mcp_gateway.schemas import ToolSchemaError, validate_schema_definition
from app.mcp_gateway.upstream import DestinationPolicy, discover_upstream_tools
from app.upstream_secrets.resolver import CredentialResolver

logger = logging.getLogger("asg.governance.discovery")
_DRIFT_LOCK_KEY = 0x4153_4707


@dataclass
class DiscoveryResult:
    upstream_id: uuid.UUID
    complete: bool
    new_proposals: list[uuid.UUID] = field(default_factory=list)
    unchanged: list[uuid.UUID] = field(default_factory=list)
    invalid: list[dict[str, str]] = field(default_factory=list)
    quarantined_versions: list[uuid.UUID] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "upstream_server_id": str(self.upstream_id),
            "complete": self.complete,
            "new_proposals": [str(item) for item in self.new_proposals],
            "unchanged_proposals": [str(item) for item in self.unchanged],
            "invalid_definitions": self.invalid,
            "quarantined_versions": [str(item) for item in self.quarantined_versions],
        }


async def _known_names(
    session: AsyncSession, organization_id: uuid.UUID, upstream_id: uuid.UUID
) -> dict[str, str]:
    """Names an agent or reviewer could confuse with a newly discovered tool."""
    names: dict[str, str] = {}
    for public_name, upstream_name, tool_upstream in (
        await session.execute(
            select(Tool.public_name, Tool.upstream_name, Tool.upstream_server_id).where(
                Tool.organization_id == organization_id
            )
        )
    ).all():
        names.setdefault(public_name, "tool.public_name")
        if tool_upstream != upstream_id:
            names.setdefault(upstream_name, "tool.upstream_name")
    for upstream_name in (
        await session.scalars(
            select(ToolProposal.upstream_name)
            .where(
                ToolProposal.organization_id == organization_id,
                ToolProposal.upstream_server_id != upstream_id,
            )
            .distinct()
        )
    ).all():
        names.setdefault(upstream_name, "proposal.upstream_name")
    return names


async def record_discovery(
    session: AsyncSession,
    *,
    upstream: UpstreamServer,
    settings: Settings,
    principal: AdminPrincipal | None,
    request: Request | None,
    resolver: CredentialResolver | None = None,
) -> DiscoveryResult:
    """Discover ``upstream`` and record proposals and drift. Caller commits.

    Uses the upstream's gateway-managed credential when one is bound; a
    credential that cannot be resolved raises ``SecretError`` (fail closed).
    """
    assert upstream.endpoint_url is not None
    target = await DestinationPolicy(settings).prepare(upstream.endpoint_url)
    credential = await session.scalar(
        select(UpstreamCredential).where(
            UpstreamCredential.organization_id == upstream.organization_id,
            UpstreamCredential.upstream_server_id == upstream.id,
            UpstreamCredential.status == "active",
        )
    )
    headers: dict[str, str] | None = None
    if credential is not None:
        resolved = await (resolver or CredentialResolver(settings)).resolve(
            credential, target.destination
        )
        headers = resolved.headers
    listing = await discover_upstream_tools(
        upstream.endpoint_url, settings, target=target, credential_headers=headers
    )
    now = datetime.now(UTC)
    organization_id = upstream.organization_id
    result = DiscoveryResult(upstream_id=upstream.id, complete=listing.complete)
    known = await _known_names(session, organization_id, upstream.id)
    observed: dict[str, str] = {}

    for tool in listing.tools:
        raw = tool.model_dump(mode="json", by_alias=True)
        try:
            canonical = canonicalize(raw)
        except DefinitionError as exc:
            result.invalid.append({"name": str(raw.get("name"))[:200], "error": str(exc)})
            continue
        name = canonical.document["name"]
        if name in observed:
            result.invalid.append({"name": name, "error": "Duplicate tool name in listing"})
            continue
        observed[name] = canonical.digest
        flags = list(canonical.flags)
        flags.extend(collision_flags(name, known))
        try:
            validate_schema_definition(canonical.document["inputSchema"])
            if canonical.document["outputSchema"] is not None:
                validate_schema_definition(canonical.document["outputSchema"])
        except ToolSchemaError:
            flags.append("SCHEMA_REJECTED")

        existing = await session.scalar(
            select(ToolProposal).where(
                ToolProposal.organization_id == organization_id,
                ToolProposal.upstream_server_id == upstream.id,
                ToolProposal.upstream_name == name,
                ToolProposal.definition_digest == canonical.digest,
            )
        )
        if existing is not None:
            existing.last_seen_at = now
            result.unchanged.append(existing.id)
            continue
        previous = await session.scalar(
            select(ToolProposal)
            .where(
                ToolProposal.organization_id == organization_id,
                ToolProposal.upstream_server_id == upstream.id,
                ToolProposal.upstream_name == name,
            )
            .order_by(ToolProposal.last_seen_at.desc())
            .limit(1)
        )
        if previous is not None:
            flags.append("DEFINITION_DRIFT")
        proposal = ToolProposal(
            id=uuid.uuid4(),
            organization_id=organization_id,
            upstream_server_id=upstream.id,
            upstream_name=name,
            definition=canonical.document,
            definition_digest=canonical.digest,
            status="pending",
            flags=list(dict.fromkeys(flags)),
            previous_proposal_id=previous.id if previous is not None else None,
            discovered_by_admin_membership_id=principal.membership_id if principal else None,
            first_seen_at=now,
            last_seen_at=now,
        )
        session.add(proposal)
        await session.flush()
        result.new_proposals.append(proposal.id)
        add_governance_event(
            session,
            request=request,
            principal=principal,
            organization_id=organization_id,
            event_type="tool.proposal.recorded",
            reason=None,
            resource_kind="tool_proposal",
            resource_id=proposal.id,
            reason_code="DEFINITION_DRIFT" if previous is not None else "NEW_DEFINITION",
            extra={"definition_digest": canonical.digest, "flags": proposal.flags},
        )

    await _quarantine_drift(
        session,
        upstream=upstream,
        observed=observed,
        complete=listing.complete,
        principal=principal,
        request=request,
        result=result,
    )
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=organization_id,
        event_type="upstream.discovered",
        reason=None,
        resource_kind="upstream",
        resource_id=upstream.id,
        extra={
            "tools_listed": len(listing.tools),
            "complete": listing.complete,
            "new_proposals": len(result.new_proposals),
            "quarantined_versions": len(result.quarantined_versions),
        },
    )
    return result


async def _quarantine_drift(
    session: AsyncSession,
    *,
    upstream: UpstreamServer,
    observed: dict[str, str],
    complete: bool,
    principal: AdminPrincipal | None,
    request: Request | None,
    result: DiscoveryResult,
) -> None:
    rows = (
        await session.execute(
            select(Tool, ToolVersion)
            .join(
                ToolVersion,
                (ToolVersion.tool_id == Tool.id)
                & (ToolVersion.organization_id == Tool.organization_id),
            )
            .where(
                Tool.organization_id == upstream.organization_id,
                Tool.upstream_server_id == upstream.id,
                ToolVersion.state == "active",
            )
        )
    ).all()
    for tool, version in rows:
        if version.definition_digest is None:
            continue  # legacy unpinned version (pre-0009); documented limitation
        current = observed.get(tool.upstream_name)
        if current == version.definition_digest:
            continue
        if current is None and not complete:
            continue  # absence in a truncated listing proves nothing
        reason_code = "UPSTREAM_TOOL_MISSING" if current is None else "DEFINITION_DRIFT"
        changed = await session.execute(
            update(ToolVersion)
            .where(ToolVersion.id == version.id, ToolVersion.state == "active")
            .values(
                state="quarantined",
                state_changed_at=datetime.now(UTC),
                state_reason=reason_code,
            )
            .returning(ToolVersion.id)
        )
        if changed.scalar_one_or_none() is None:
            continue
        result.quarantined_versions.append(version.id)
        add_governance_event(
            session,
            request=request,
            principal=principal,
            organization_id=upstream.organization_id,
            event_type="tool.version.quarantined",
            reason=None,
            resource_kind="tool_version",
            resource_id=version.id,
            reason_code=reason_code,
            tool_id=tool.id,
            tool_version_id=version.id,
            extra={"pinned_digest": version.definition_digest, "observed_digest": current},
        )
        logger.warning(
            "Active tool version quarantined after upstream drift",
            extra={
                "event": "asg.alert.tool_quarantined",
                "tool_id": str(tool.id),
                "organization_id": str(upstream.organization_id),
                "reason_code": reason_code,
            },
        )


async def run_scheduled_drift_check(
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    resolver: CredentialResolver | None = None,
) -> int:
    """Re-check every active upstream once; returns how many were checked.

    A transaction-scoped advisory lock keeps replicas from checking twice.
    Each upstream is checked in its own transaction so one failure (the
    upstream is down, say) does not block the others; failures are logged.
    """
    async with session_factory() as session, session.begin():
        acquired = await session.scalar(
            text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": _DRIFT_LOCK_KEY}
        )
        if not acquired:
            return 0
        upstream_ids = list(
            (
                await session.scalars(
                    select(UpstreamServer.id).where(
                        UpstreamServer.status == "active",
                        UpstreamServer.transport == "streamable_http",
                    )
                )
            ).all()
        )
        checked = 0
        for upstream_id in upstream_ids:
            try:
                async with session_factory() as work, work.begin():
                    upstream = await work.scalar(
                        select(UpstreamServer).where(
                            UpstreamServer.id == upstream_id, UpstreamServer.status == "active"
                        )
                    )
                    if upstream is None:
                        continue
                    await record_discovery(
                        work,
                        upstream=upstream,
                        settings=settings,
                        principal=None,
                        request=None,
                        resolver=resolver,
                    )
                checked += 1
            except Exception:
                # An unreachable upstream is not drift; its calls fail on their own.
                logger.warning(
                    "Scheduled drift check failed for an upstream",
                    extra={"event": "asg.alert.drift_check_failed", "count": 1},
                )
        return checked


async def run_drift_scheduler(
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    resolver: CredentialResolver | None = None,
) -> None:
    """Background loop for the application lifespan; never fatal."""
    import asyncio

    while True:
        await asyncio.sleep(settings.tool_drift_check_interval_seconds)
        try:
            await run_scheduled_drift_check(session_factory, settings, resolver)
        except Exception:
            logger.exception("Scheduled drift check run failed")
