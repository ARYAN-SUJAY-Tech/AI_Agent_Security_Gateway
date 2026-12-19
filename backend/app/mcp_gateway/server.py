"""Governed MCP server: discovery and invocation pipeline (Milestone 6).

Invocation order (ADR 0006, 0008, 0009):

1. Resolve the tenant tool and its explicit active version.
2. Extract operation and resource identity with the approved mapping and
   authorize. The authorization decision audit is committed first (I-5);
   on audit failure nothing executes.
3. Validate arguments against the active version's input schema. This runs
   only after authorization so unauthorized agents cannot probe schemas.
4. Pre-dispatch checks: credential references, destination policy and DNS
   pinning, bounded wait for a concurrency slot. Failures here are recorded
   as ``failed`` with ``dispatched=false``.
5. Commit a ``tool.dispatch`` event, then send exactly one ``tools/call``.
6. Record the terminal ``tool.execution`` event: ``success``, ``failure``
   (only when non-execution or an upstream error is established) or
   ``unknown``. If that write fails the agent receives an outcome-unknown
   error with the correlation ID and an operational alert is logged; the
   reconciler later closes the dispatch.

Unknown tools and denied calls return the same message, so tool existence is
not revealed across or within tenants. The real reason (unknown, disabled,
quarantined, ...) is recorded for administrators as a denied
``authorization.decision``.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

import anyio
from mcp.server import Server, ServerRequestContext
from mcp.shared.exceptions import MCPError
from mcp.types import (
    INVALID_PARAMS,
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
)
from mcp.types import (
    Tool as MCPTool,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import __version__
from app.auth.principals import AgentPrincipal
from app.authorization.service import (
    AuthorizationAuditError,
    DiscoveryCandidate,
    authorize_tool_operation,
    discoverable_tool_ids,
)
from app.core.config import Settings
from app.database.models import (
    AuditEvent,
    Tool,
    ToolVersion,
    UpstreamCredential,
    UpstreamServer,
)
from app.mcp_gateway.circuit import TRANSPORT_FAILURES, CircuitBreaker
from app.mcp_gateway.context import get_current_principal
from app.mcp_gateway.cursors import CursorCodec, InvalidCursorError
from app.mcp_gateway.resources import (
    ResourceResolutionError,
    resolve_operation,
    resolve_resource_id,
)
from app.mcp_gateway.schemas import (
    ToolSchemaError,
    validate_schema_definition,
    validate_structured_output_async,
    validate_tool_arguments_async,
)
from app.mcp_gateway.upstream import (
    DestinationPolicy,
    ExecutionState,
    InvocationTrace,
    UpstreamCallError,
    UpstreamEndpointError,
    UpstreamTarget,
    call_upstream_tool,
)
from app.upstream_secrets.providers import SecretError  # noqa: E402
from app.upstream_secrets.resolver import CredentialResolver  # noqa: E402

logger = logging.getLogger("asg.mcp")

CORRELATION_META_KEY = "io.asg/correlationId"
MSG_NOT_AVAILABLE = "Tool is not available or permission was denied."
MSG_INVALID_ARGUMENTS = "Invalid tool arguments."
MSG_NOT_DISPATCHED = "Tool invocation could not be completed; the upstream tool was not called."
MSG_FAILED = "Tool invocation failed."
MSG_UNKNOWN = (
    "Tool invocation outcome is unknown; the upstream tool may have completed the "
    "operation. Do not retry automatically."
)
MSG_WITHHELD = (
    "The upstream tool completed, but its result did not match the approved output "
    "schema and was withheld."
)
MSG_GATEWAY_ERROR = "Tool invocation could not be completed."

# Requested names are untrusted; only well-formed ones are written to the audit
# trail, and never one that looks like a misplaced agent credential (I-6).
_AUDITABLE_NAME = re.compile(r"(?!.*asg_live_)[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")

_AUDIT_OUTCOME: dict[str, str] = {
    "succeeded": "success",
    "failed": "failure",
    "outcome_unknown": "unknown",
}


@dataclass(slots=True)
class _Invocation:
    principal: AgentPrincipal
    correlation_id: uuid.UUID
    request_id: str | None
    started: float = field(default_factory=time.perf_counter)
    tool_id: uuid.UUID | None = None
    tool_version_id: uuid.UUID | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)
    dispatched: bool = False
    finished: bool = False
    trace: InvocationTrace = field(default_factory=InvocationTrace)

    @property
    def resource_hash(self) -> str | None:
        if self.resource_id is None:
            return None
        return hashlib.sha256(self.resource_id.encode("utf-8")).hexdigest()

    @property
    def duration_ms(self) -> float:
        return round((time.perf_counter() - self.started) * 1000, 2)


@dataclass(frozen=True, slots=True)
class _ApprovedTool:
    tool: Tool
    version: ToolVersion
    upstream: UpstreamServer


def _tool_to_protocol(tool: Tool, version: ToolVersion) -> MCPTool:
    validate_schema_definition(version.input_schema)
    if version.output_schema is not None:
        validate_schema_definition(version.output_schema)
    return MCPTool(
        name=tool.public_name,
        # The pinned, approved description; never a live upstream string.
        description=(version.description or tool.description or "Approved gateway tool")[:2_000],
        input_schema=version.input_schema,
        output_schema=version.output_schema,
    )


def _approved_tools_query(organization_id: uuid.UUID) -> Any:
    return (
        select(Tool, ToolVersion, UpstreamServer)
        .join(
            ToolVersion,
            (ToolVersion.id == Tool.active_version_id)
            & (ToolVersion.tool_id == Tool.id)
            & (ToolVersion.organization_id == Tool.organization_id),
        )
        .join(
            UpstreamServer,
            (UpstreamServer.id == Tool.upstream_server_id)
            & (UpstreamServer.organization_id == Tool.organization_id),
        )
        .where(
            Tool.organization_id == organization_id,
            Tool.status == "active",
            UpstreamServer.status == "active",
            # Only an approved, active, non-quarantined version executes (ADR 0010).
            ToolVersion.state == "active",
        )
    )


class MCPGateway:
    def __init__(
        self,
        session_factory_provider: Callable[[], async_sessionmaker[AsyncSession] | None],
        settings: Settings,
        credential_resolver: CredentialResolver | None = None,
    ) -> None:
        self._session_factory_provider = session_factory_provider
        self._settings = settings
        self._concurrency = asyncio.Semaphore(settings.mcp_max_concurrent_calls)
        self._destinations = DestinationPolicy(settings)
        self._cursors = CursorCodec(settings.mcp_cursor_secret)
        self._credentials = credential_resolver or CredentialResolver(settings)
        self._circuits = CircuitBreaker(
            settings.upstream_circuit_failure_threshold, settings.upstream_circuit_reset_seconds
        )

    def build_server(self) -> Server:
        return Server(
            "AI Agent Security Gateway",
            version=__version__,
            on_list_tools=self.list_tools,
            on_call_tool=self.call_tool,
        )

    def _session_factory(self) -> async_sessionmaker[AsyncSession]:
        factory = self._session_factory_provider()
        if factory is None:
            raise RuntimeError("Database is unavailable")
        return factory

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------

    async def list_tools(
        self,
        ctx: ServerRequestContext,
        params: PaginatedRequestParams | None,
    ) -> ListToolsResult:
        principal = get_current_principal()
        after: str | None = None
        if params is not None and params.cursor is not None:
            try:
                after = self._cursors.decode(
                    params.cursor,
                    organization_id=principal.organization_id,
                    agent_id=principal.agent_id,
                )
            except InvalidCursorError as exc:
                raise MCPError(INVALID_PARAMS, "Invalid cursor") from exc

        async with self._session_factory()() as session:
            statement = _approved_tools_query(principal.organization_id).order_by(
                Tool.public_name, Tool.id
            )
            if after is not None:
                statement = statement.where(Tool.public_name > after)
            rows = (await session.execute(statement)).all()
            candidates: list[DiscoveryCandidate] = []
            for tool, version, _upstream in rows:
                try:
                    operation = resolve_operation(version.configuration)
                except ResourceResolutionError:
                    continue
                candidates.append(DiscoveryCandidate(tool_id=tool.id, operation=operation))
            visible = await discoverable_tool_ids(
                session, principal=principal, candidates=candidates
            )

        page_size = self._settings.mcp_max_tools_per_page
        tools: list[MCPTool] = []
        next_cursor: str | None = None
        for tool, version, _upstream in rows:
            if tool.id not in visible:
                continue
            try:
                protocol_tool = _tool_to_protocol(tool, version)
            except ToolSchemaError:
                logger.warning(
                    "Omitting tool with invalid approved schema",
                    extra={
                        "tool_id": str(tool.id),
                        "organization_id": str(principal.organization_id),
                    },
                )
                continue
            if len(tools) == page_size:
                next_cursor = self._cursors.encode(
                    organization_id=principal.organization_id,
                    agent_id=principal.agent_id,
                    after=tools[-1].name,
                )
                break
            tools.append(protocol_tool)
        # Per-agent results: never shareable, never cached (revocation is immediate).
        return ListToolsResult(
            tools=tools, next_cursor=next_cursor, ttl_ms=0, cache_scope="private"
        )

    # ------------------------------------------------------------------
    # Invocation
    # ------------------------------------------------------------------

    async def call_tool(
        self,
        ctx: ServerRequestContext,
        params: CallToolRequestParams,
    ) -> CallToolResult:
        invocation = _Invocation(
            principal=get_current_principal(),
            correlation_id=uuid.uuid4(),
            request_id=str(ctx.request_id) if ctx.request_id is not None else None,
        )
        try:
            return await self._call_tool(invocation, params)
        except BaseException as exc:
            if invocation.dispatched and not invocation.finished:
                # Cancellation or an unexpected error after dispatch: the
                # upstream may have acted. Record it, shielded from cancellation.
                with anyio.CancelScope(shield=True), anyio.move_on_after(5):
                    await self._finish(invocation, "outcome_unknown", _reason_for(exc))
            elif isinstance(exc, Exception) and not invocation.finished:
                with anyio.CancelScope(shield=True), anyio.move_on_after(5):
                    await self._finish(invocation, "failed", "GATEWAY_ERROR")
            if isinstance(exc, Exception) and not isinstance(exc, MCPError):
                logger.exception(
                    "MCP tool invocation failed",
                    extra={"correlation_id": str(invocation.correlation_id)},
                )
                if invocation.dispatched:
                    return self._error(MSG_UNKNOWN, invocation)
                return self._error(MSG_GATEWAY_ERROR, invocation)
            raise

    async def _call_tool(
        self, invocation: _Invocation, params: CallToolRequestParams
    ) -> CallToolResult:
        principal = invocation.principal
        raw_arguments = params.arguments if params.arguments is not None else {}
        if not isinstance(raw_arguments, dict):
            return self._error(MSG_INVALID_ARGUMENTS, invocation)
        invocation.arguments = raw_arguments

        approved = await self._load_tool(principal.organization_id, params.name)
        if approved is None:
            return await self._refuse_unavailable(invocation, params.name)
        tool, version, upstream = approved.tool, approved.version, approved.upstream
        invocation.tool_id = tool.id
        invocation.tool_version_id = version.id

        # Missing/invalid mappings still go through the audited authorization
        # service, which denies them (empty operation or no resource identity).
        try:
            operation = resolve_operation(version.configuration)
        except ResourceResolutionError:
            operation = ""
        try:
            invocation.resource_id = resolve_resource_id(version.configuration, raw_arguments)
        except ResourceResolutionError:
            invocation.resource_id = None

        try:
            async with self._session_factory()() as authorization_session:
                authorization = await authorize_tool_operation(
                    authorization_session,
                    principal=principal,
                    tool_id=tool.id,
                    operation=operation,
                    resource_id=invocation.resource_id,
                    correlation_id=invocation.correlation_id,
                    request_id=invocation.request_id,
                )
        except AuthorizationAuditError:
            logger.critical(
                "Authorization audit persistence failed; execution refused",
                extra={
                    "event": "asg.alert.authorization_audit_failed",
                    "correlation_id": str(invocation.correlation_id),
                },
            )
            return self._error(MSG_GATEWAY_ERROR, invocation)
        if not authorization.decision.allowed:
            return self._error(MSG_NOT_AVAILABLE, invocation)
        invocation.resource_type = authorization.decision.resource_type or None

        try:
            arguments = await validate_tool_arguments_async(version.input_schema, raw_arguments)
        except ToolSchemaError:
            await self._finish(invocation, "failed", "INVALID_ARGUMENTS")
            return self._error(MSG_INVALID_ARGUMENTS, invocation)

        prepared = await self._prepare_target(invocation, upstream)
        if prepared is None:
            return self._error(MSG_NOT_DISPATCHED, invocation)
        target, credential_headers = prepared
        circuit_key = str(upstream.id)
        if not self._circuits.allow(circuit_key):
            await self._finish(invocation, "failed", "UPSTREAM_CIRCUIT_OPEN")
            return self._error(MSG_NOT_DISPATCHED, invocation)

        timeout_seconds = min(tool.timeout_ms / 1000, self._settings.mcp_max_timeout_seconds)
        deadline = time.monotonic() + timeout_seconds
        try:
            async with asyncio.timeout(timeout_seconds):
                await self._concurrency.acquire()
        except TimeoutError:
            self._circuits.release(circuit_key)
            await self._finish(invocation, "failed", "GATEWAY_CONCURRENCY_EXHAUSTED")
            return self._error(MSG_NOT_DISPATCHED, invocation)

        try:
            if not await self._record_dispatch(invocation, target):
                self._circuits.release(circuit_key)
                return self._error(MSG_NOT_DISPATCHED, invocation)
            invocation.dispatched = True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._circuits.release(circuit_key)
                await self._finish(invocation, "failed", "UPSTREAM_NOT_DISPATCHED")
                return self._error(MSG_NOT_DISPATCHED, invocation)
            try:
                result = await call_upstream_tool(
                    target,
                    tool.upstream_name,
                    arguments,
                    settings=self._settings,
                    timeout_seconds=remaining,
                    trace=invocation.trace,
                    credential_headers=credential_headers,
                )
            except UpstreamCallError as exc:
                self._circuits.record(
                    circuit_key, transport_failure=exc.reason_code in TRANSPORT_FAILURES
                )
                return await self._finish_with_error(invocation, exc.state, exc.reason_code)
            except BaseException:
                self._circuits.release(circuit_key)
                raise
            self._circuits.record(circuit_key, transport_failure=False)
        finally:
            self._concurrency.release()

        if result.is_error:
            if not await self._finish(invocation, "failed", "UPSTREAM_TOOL_ERROR"):
                return self._error(MSG_UNKNOWN, invocation)
            return self._relay(result, invocation)

        if version.output_schema is not None:
            try:
                if result.structured_content is None:
                    raise ToolSchemaError("Required structured output is missing")
                await validate_structured_output_async(
                    version.output_schema, result.structured_content
                )
            except ToolSchemaError:
                # The side effect happened; record that and withhold the result.
                if not await self._finish(invocation, "succeeded", "RESULT_WITHHELD_OUTPUT_SCHEMA"):
                    return self._error(MSG_UNKNOWN, invocation)
                return self._error(MSG_WITHHELD, invocation)

        if not await self._finish(invocation, "succeeded", "UPSTREAM_COMPLETED"):
            return self._error(MSG_UNKNOWN, invocation)
        return self._relay(result, invocation)

    async def _load_tool(self, organization_id: uuid.UUID, name: str) -> _ApprovedTool | None:
        async with self._session_factory()() as session:
            row = (
                await session.execute(
                    _approved_tools_query(organization_id).where(Tool.public_name == name)
                )
            ).one_or_none()
        if row is None:
            return None
        tool, version, upstream = row
        return _ApprovedTool(tool=tool, version=version, upstream=upstream)

    async def _refuse_unavailable(self, invocation: _Invocation, name: str) -> CallToolResult:
        """Record why a tool cannot be called, then refuse without revealing it."""
        organization_id = invocation.principal.organization_id
        try:
            async with self._session_factory()() as session:
                row = (
                    await session.execute(
                        select(Tool.id, Tool.status, ToolVersion, UpstreamServer.status)
                        .join(UpstreamServer, UpstreamServer.id == Tool.upstream_server_id)
                        .outerjoin(ToolVersion, ToolVersion.id == Tool.active_version_id)
                        .where(Tool.organization_id == organization_id, Tool.public_name == name)
                    )
                ).one_or_none()
                version: ToolVersion | None = None
                if row is None:
                    reason_code = "TOOL_UNKNOWN"
                else:
                    invocation.tool_id, tool_status, version, upstream_status = row
                    if version is not None and version.state == "quarantined":
                        reason_code = "TOOL_QUARANTINED"
                    elif tool_status != "active":
                        reason_code = "TOOL_DISABLED"
                    elif upstream_status != "active":
                        reason_code = "UPSTREAM_DISABLED"
                    elif version is None or version.state != "active":
                        reason_code = "TOOL_NOT_ACTIVATED"
                    else:  # became available since the first lookup
                        reason_code = "TOOL_NOT_AVAILABLE"
                if version is not None:
                    invocation.tool_version_id = version.id
                    try:
                        # Only its hash is stored, as for any other decision.
                        invocation.resource_id = resolve_resource_id(
                            version.configuration, invocation.arguments
                        )
                    except ResourceResolutionError:
                        pass
                session.add(
                    self._event(
                        invocation,
                        event_type="authorization.decision",
                        outcome="denied",
                        reason_code=reason_code,
                        metadata={
                            "requested_tool": name if _AUDITABLE_NAME.fullmatch(name) else None
                        },
                    )
                )
                await session.commit()
        except Exception:
            logger.critical(
                "A refused tool call could not be recorded",
                extra={
                    "event": "asg.alert.authorization_audit_failed",
                    "correlation_id": str(invocation.correlation_id),
                },
            )
            return self._error(MSG_GATEWAY_ERROR, invocation)
        return self._error(MSG_NOT_AVAILABLE, invocation)

    async def _prepare_target(
        self, invocation: _Invocation, upstream: UpstreamServer
    ) -> tuple[UpstreamTarget, dict[str, str] | None] | None:
        """Destination checks, then the upstream credential (ADR 0011).

        The inbound agent credential is never forwarded (I-6). A gateway-managed
        credential is resolved here, before dispatch; any failure fails closed
        without contacting the upstream.
        """
        if upstream.credential_secret_ref:
            # Legacy free-form reference column: never used; bind via the API.
            await self._finish(invocation, "failed", "SECRET_PROVIDER_UNAVAILABLE")
            return None
        if not upstream.endpoint_url:
            await self._finish(invocation, "failed", "UPSTREAM_ENDPOINT_MISSING")
            return None
        try:
            target = await self._destinations.prepare(upstream.endpoint_url)
        except UpstreamEndpointError as exc:
            logger.warning(
                "Upstream destination refused",
                extra={
                    "correlation_id": str(invocation.correlation_id),
                    "reason_code": exc.reason_code,
                },
            )
            await self._finish(invocation, "failed", exc.reason_code)
            return None
        credential = await self._active_credential(upstream)
        if credential is None:
            return target, None
        try:
            resolved = await self._credentials.resolve(credential, target.destination)
        except SecretError as exc:
            logger.warning(
                "Upstream credential unavailable; call refused",
                extra={
                    "event": "asg.alert.upstream_credential_unavailable",
                    "correlation_id": str(invocation.correlation_id),
                    "reason_code": exc.reason_code,
                },
            )
            await self._finish(invocation, "failed", exc.reason_code)
            return None
        return target, resolved.headers

    async def _active_credential(self, upstream: UpstreamServer) -> UpstreamCredential | None:
        async with self._session_factory()() as session:
            credential: UpstreamCredential | None = await session.scalar(
                select(UpstreamCredential).where(
                    UpstreamCredential.organization_id == upstream.organization_id,
                    UpstreamCredential.upstream_server_id == upstream.id,
                    UpstreamCredential.status == "active",
                )
            )
            return credential

    async def _finish_with_error(
        self, invocation: _Invocation, state: ExecutionState, reason_code: str
    ) -> CallToolResult:
        written = await self._finish(invocation, state, reason_code)
        if state == "outcome_unknown" or not written:
            return self._error(MSG_UNKNOWN, invocation)
        if invocation.trace.call_attempted and not invocation.trace.call_not_delivered:
            return self._error(MSG_FAILED, invocation)
        return self._error(MSG_NOT_DISPATCHED, invocation)

    # ------------------------------------------------------------------
    # Append-only invocation events
    # ------------------------------------------------------------------

    def _event(
        self,
        invocation: _Invocation,
        *,
        event_type: str,
        outcome: str,
        reason_code: str | None,
        metadata: dict[str, Any],
    ) -> AuditEvent:
        principal = invocation.principal
        return AuditEvent(
            organization_id=principal.organization_id,
            actor_type="agent",
            actor_id=principal.agent_id,
            agent_id=principal.agent_id,
            credential_id=principal.credential_id,
            event_type=event_type,
            outcome=outcome,
            reason_code=reason_code,
            tool_id=invocation.tool_id,
            tool_version_id=invocation.tool_version_id,
            correlation_id=invocation.correlation_id,
            request_id=invocation.request_id,
            resource_type=invocation.resource_type,
            resource_reference_hash=invocation.resource_hash,
            metadata_json=metadata,
        )

    async def _commit(self, event: AuditEvent) -> None:
        async with self._session_factory()() as session:
            session.add(event)
            await session.commit()

    async def _record_dispatch(self, invocation: _Invocation, target: UpstreamTarget) -> bool:
        """Commit the dispatched state before any upstream request is sent."""
        try:
            await self._commit(
                self._event(
                    invocation,
                    event_type="tool.dispatch",
                    outcome="success",
                    reason_code="DISPATCHED",
                    metadata={
                        "execution_state": "dispatched",
                        "destination": str(target.destination),
                        "via_egress_proxy": target.pinned_addresses is None,
                    },
                )
            )
        except Exception:
            logger.critical(
                "Dispatch record could not be persisted; upstream call not sent",
                extra={
                    "event": "asg.alert.dispatch_write_failed",
                    "correlation_id": str(invocation.correlation_id),
                },
            )
            return False
        return True

    async def _finish(
        self,
        invocation: _Invocation,
        state: Literal["succeeded", "failed", "outcome_unknown"],
        reason_code: str,
    ) -> bool:
        """Append the terminal execution event. Returns False if it was not persisted."""
        invocation.finished = True
        if invocation.tool_id is None:
            return True
        execution_state = state if invocation.dispatched else "not_dispatched"
        try:
            await self._commit(
                self._event(
                    invocation,
                    event_type="tool.execution",
                    outcome=_AUDIT_OUTCOME[state],
                    reason_code=reason_code,
                    metadata={
                        "execution_state": execution_state,
                        "dispatched": invocation.dispatched,
                        "duration_ms": invocation.duration_ms,
                        "response_bytes": invocation.trace.response_bytes,
                    },
                )
            )
        except Exception:
            logger.critical(
                "Invocation outcome could not be persisted",
                extra={
                    "event": "asg.alert.outcome_write_failed",
                    "correlation_id": str(invocation.correlation_id),
                    "execution_state": execution_state,
                },
            )
            return False
        return True

    # ------------------------------------------------------------------
    # Results
    # ------------------------------------------------------------------

    @staticmethod
    def _meta(invocation: _Invocation) -> dict[str, Any]:
        return {CORRELATION_META_KEY: str(invocation.correlation_id)}

    def _relay(self, result: CallToolResult, invocation: _Invocation) -> CallToolResult:
        # Upstream content is untrusted data (I-7); it is relayed, never interpreted.
        return CallToolResult(
            content=result.content,
            structured_content=result.structured_content,
            is_error=result.is_error,
            _meta=self._meta(invocation),
        )

    def _error(self, message: str, invocation: _Invocation) -> CallToolResult:
        return CallToolResult(
            content=[
                TextContent(
                    type="text",
                    text=f"{message} Correlation ID: {invocation.correlation_id}",
                )
            ],
            is_error=True,
            _meta=self._meta(invocation),
        )


def _reason_for(exc: BaseException) -> str:
    if isinstance(exc, asyncio.CancelledError) or isinstance(exc, anyio.get_cancelled_exc_class()):
        return "CANCELLED_AFTER_DISPATCH"
    return "GATEWAY_ERROR_AFTER_DISPATCH"
