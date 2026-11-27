"""Marks stale dispatched invocations as outcome-unknown (WP6.3, ADR 0008).

A ``tool.dispatch`` audit event without a terminal ``tool.execution`` event
after ``stale_after`` means the gateway lost track of the call (process
crash, outcome-write failure, network partition). The reconciler appends a
``tool.execution`` event with outcome ``unknown``; it never updates or
deletes audit rows. A PostgreSQL transaction-scoped advisory lock makes
concurrent reconcilers on several replicas safe.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, exists, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from app.database.models import AuditEvent

logger = logging.getLogger("asg.mcp.reconciler")

_ADVISORY_LOCK_KEY = 0x4153_4706  # "ASG" + 6: stable application-wide key
_LOOKBACK = timedelta(days=7)
_BATCH_LIMIT = 500


async def reconcile_stale_dispatches(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    stale_after_seconds: int,
    now: datetime | None = None,
) -> int:
    """Append outcome-unknown events for stale dispatches; return how many."""
    current = now or datetime.now(UTC)
    cutoff = current - timedelta(seconds=stale_after_seconds)
    terminal = aliased(AuditEvent)
    async with session_factory() as session, session.begin():
        await session.execute(
            text("SELECT pg_advisory_xact_lock(:key)"), {"key": _ADVISORY_LOCK_KEY}
        )
        stale = (
            await session.scalars(
                select(AuditEvent)
                .where(
                    AuditEvent.event_type == "tool.dispatch",
                    AuditEvent.occurred_at < cutoff,
                    AuditEvent.occurred_at > current - _LOOKBACK,
                    ~exists().where(
                        and_(
                            terminal.correlation_id == AuditEvent.correlation_id,
                            terminal.event_type == "tool.execution",
                        )
                    ),
                )
                .order_by(AuditEvent.occurred_at)
                .limit(_BATCH_LIMIT)
            )
        ).all()
        for dispatch in stale:
            session.add(
                AuditEvent(
                    organization_id=dispatch.organization_id,
                    actor_type="system",
                    agent_id=dispatch.agent_id,
                    credential_id=dispatch.credential_id,
                    event_type="tool.execution",
                    outcome="unknown",
                    reason_code="RECONCILED_STALE_DISPATCH",
                    tool_id=dispatch.tool_id,
                    tool_version_id=dispatch.tool_version_id,
                    correlation_id=dispatch.correlation_id,
                    request_id=dispatch.request_id,
                    resource_type=dispatch.resource_type,
                    resource_reference_hash=dispatch.resource_reference_hash,
                    metadata_json={"execution_state": "outcome_unknown", "reconciled": True},
                )
            )
    if stale:
        logger.warning(
            "Marked stale dispatched invocations as outcome unknown",
            extra={"event": "asg.alert.stale_dispatch", "count": len(stale)},
        )
    return len(stale)


async def run_reconciler(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    interval_seconds: int,
    stale_after_seconds: int,
) -> None:
    """Background loop; errors are logged and retried, never fatal."""
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await reconcile_stale_dispatches(
                session_factory, stale_after_seconds=stale_after_seconds
            )
        except Exception:
            logger.exception("Invocation reconciler run failed")
