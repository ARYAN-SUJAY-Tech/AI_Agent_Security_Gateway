"""Regression tests for the Milestone 6 review findings (docs/m6-review.md).

WP6.0 introduced these as strict xfails reproducing each finding; with the
fixes in place they are ordinary tests. Test names keep the finding IDs.
Everything here runs without PostgreSQL; the end-to-end equivalents with a
real database live in ``test_mcp_interoperability.py``.
"""

from __future__ import annotations

import asyncio
import socket
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.types import CallToolResult, TextContent
from mcp_upstream_fixture import ControlledUpstream, running_upstream

from app.auth.principals import AgentPrincipal
from app.authorization.engine import AuthorizationDecision, AuthorizationResult
from app.authorization.service import AuthorizationAuditError
from app.core.config import Settings
from app.mcp_gateway import server as gateway_server
from app.mcp_gateway.context import reset_current_principal, set_current_principal
from app.mcp_gateway.destinations import Destination
from app.mcp_gateway.schemas import ToolSchemaError, validate_schema_definition
from app.mcp_gateway.upstream import (
    DestinationPolicy,
    InvocationTrace,
    UpstreamCallError,
    UpstreamEndpointError,
    UpstreamTarget,
    call_upstream_tool,
)


@pytest.fixture
async def upstream():
    async with running_upstream() as controlled:
        yield controlled


def _settings_for(upstream: ControlledUpstream, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "app_env": "test",
        "upstream_allowed_destinations": [upstream.origin],
        "upstream_allow_private_networks": True,
    }
    values.update(overrides)
    return Settings(**values)


async def _call(upstream: ControlledUpstream, *, timeout: float = 5.0, **overrides: Any):
    settings = _settings_for(upstream, **overrides)
    target = await DestinationPolicy(settings).prepare(upstream.endpoint)
    trace = InvocationTrace()
    try:
        result = await call_upstream_tool(
            target, "ok", {}, settings=settings, timeout_seconds=timeout, trace=trace
        )
    except UpstreamCallError as exc:
        return exc, trace
    return result, trace


# ---------------------------------------------------------------------------
# WP6.1 bounded upstream responses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        ("oversize", "RESPONSE_TOO_LARGE"),  # SDK JSON response, no declared length
        ("oversize_declared", "RESPONSE_TOO_LARGE"),  # Content-Length over the limit
        ("oversize_chunked", "RESPONSE_TOO_LARGE"),  # chunked, counted while streaming
        ("endless_sse", "RESPONSE_TOO_LARGE"),  # valid SSE events that never end
        ("gzip", "ENCODED_RESPONSE_REFUSED"),  # compressed body is never decoded
        ("huge_headers", "RESPONSE_HEADERS_TOO_LARGE"),
        ("redirect", "REDIRECT_REFUSED"),
    ],
)
async def test_f01_unsafe_responses_abort_near_the_limit(upstream, mode, reason):
    upstream.mode = mode
    outcome, trace = await _call(upstream)
    assert isinstance(outcome, UpstreamCallError)
    assert outcome.reason_code == reason
    # The call reached the upstream, so the side effect is not ruled out.
    assert outcome.state == "outcome_unknown"
    assert upstream.calls == 1
    # Never more than one limit's worth of body (plus one read chunk) is buffered.
    assert trace.response_bytes <= 1_048_576 + 65_536 * 2


async def test_f01_slow_drip_ends_at_the_total_deadline(upstream):
    upstream.mode = "slow_drip"
    loop = asyncio.get_running_loop()
    started = loop.time()
    outcome, _ = await _call(upstream, timeout=1.0)
    elapsed = loop.time() - started
    assert isinstance(outcome, UpstreamCallError)
    assert outcome.state == "outcome_unknown"
    assert outcome.reason_code == "UPSTREAM_TIMEOUT"
    assert elapsed < 3.0


async def test_f01_malformed_reply_is_outcome_unknown_not_failure(upstream):
    upstream.mode = "malformed_json"
    outcome, _ = await _call(upstream)
    assert isinstance(outcome, UpstreamCallError)
    assert outcome.state == "outcome_unknown"
    assert outcome.reason_code == "UPSTREAM_RESPONSE_MALFORMED"


async def test_f02_input_required_result_is_not_replayed_upstream(upstream):
    upstream.mode = "input_required"
    outcome, _ = await _call(upstream)
    assert isinstance(outcome, UpstreamCallError)
    assert outcome.reason_code == "INPUT_REQUIRED_UNSUPPORTED"
    assert upstream.calls == 1


async def test_f11_no_extra_tools_list_and_single_call(upstream):
    outcome, trace = await _call(upstream)
    assert isinstance(outcome, CallToolResult)
    assert upstream.calls == 1
    assert upstream.list_calls == 0
    assert "tools/list" not in trace.requests


async def test_f03_environment_proxy_settings_are_ignored(upstream, monkeypatch):
    # A proxy that does not exist: inheriting it would make the call fail.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    outcome, _ = await _call(upstream)
    assert isinstance(outcome, CallToolResult)


async def test_inbound_style_credentials_are_never_sent_upstream(upstream):
    outcome, _ = await _call(upstream)
    assert isinstance(outcome, CallToolResult)
    for headers in upstream.request_headers:
        assert "authorization" not in headers
        assert "cookie" not in headers
        assert headers.get("accept-encoding") == "identity"


# ---------------------------------------------------------------------------
# WP6.2 destination and egress enforcement
# ---------------------------------------------------------------------------


def _resolve_to(monkeypatch: pytest.MonkeyPatch, *addresses: str) -> list[str]:
    lookups: list[str] = []

    async def fake_getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        lookups.append(str(host))
        return [
            (
                socket.AF_INET6 if ":" in address else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (address, port),
            )
            for address in addresses
        ]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)
    return lookups


async def test_f04_allowlisted_host_on_unapproved_port_is_rejected(monkeypatch):
    _resolve_to(monkeypatch, "93.184.216.34")
    settings = Settings(
        app_env="staging", upstream_allowed_destinations=["https://tools.example.com"]
    )
    policy = DestinationPolicy(settings)
    assert (await policy.prepare("https://tools.example.com/mcp")).pinned_addresses
    assert (await policy.prepare("https://tools.example.com:443/mcp")).pinned_addresses
    for endpoint in ("https://tools.example.com:22/mcp", "http://tools.example.com/mcp"):
        with pytest.raises(UpstreamEndpointError) as excinfo:
            await policy.prepare(endpoint)
        assert excinfo.value.reason_code == "DESTINATION_NOT_ALLOWLISTED"


@pytest.mark.parametrize("address", ["169.254.169.254", "fd00:ec2::254", "100.100.100.200"])
async def test_f05_metadata_address_rejected_even_with_local_exception(monkeypatch, address):
    _resolve_to(monkeypatch, address)
    settings = Settings(
        app_env="local",
        upstream_allowed_destinations=["http://upstream.local:8080"],
        upstream_allow_private_networks=True,
    )
    with pytest.raises(UpstreamEndpointError):
        await DestinationPolicy(settings).prepare("http://upstream.local:8080/mcp")


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_f06_non_development_refuses_private_network_exception(environment):
    with pytest.raises(ValueError, match="development-only"):
        Settings(
            app_env=environment,
            mcp_allowed_hosts=["gateway.example.com:443"],
            mcp_allowed_origins=["https://console.example.com"],
            upstream_egress_proxy_url="http://egress-proxy:3128",
            mcp_cursor_secret="x" * 40,
            upstream_allow_private_networks=True,
        )


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.5", "100.64.0.1", "169.254.169.254", "::ffff:127.0.0.1", "::1"],
)
async def test_non_global_addresses_rejected_outside_local_exception(monkeypatch, address):
    _resolve_to(monkeypatch, address)
    settings = Settings(
        app_env="staging", upstream_allowed_destinations=["https://tools.example.com"]
    )
    with pytest.raises(UpstreamEndpointError):
        await DestinationPolicy(settings).prepare("https://tools.example.com/mcp")


async def test_mixed_public_and_private_answers_are_rejected(monkeypatch):
    _resolve_to(monkeypatch, "93.184.216.34", "10.1.2.3")
    settings = Settings(
        app_env="staging", upstream_allowed_destinations=["https://tools.example.com"]
    )
    with pytest.raises(UpstreamEndpointError):
        await DestinationPolicy(settings).prepare("https://tools.example.com/mcp")


async def test_f13_connection_uses_the_validated_address_without_re_resolving(
    upstream, monkeypatch
):
    """DNS rebinding: the name is resolved once; the connection is pinned to it."""
    lookups = _resolve_to(monkeypatch, "127.0.0.1")
    hostname = "rebind.example.test"
    settings = Settings(
        app_env="test",
        upstream_allowed_destinations=[f"http://{hostname}:{upstream.port}"],
        upstream_allow_private_networks=True,
    )
    target = await DestinationPolicy(settings).prepare(f"http://{hostname}:{upstream.port}/mcp")
    assert target.pinned_addresses == ("127.0.0.1",)
    assert lookups == [hostname]

    # A rebinding answer after validation must have no effect.
    _resolve_to(monkeypatch, "10.66.66.66")
    result = await call_upstream_tool(
        target, "ok", {}, settings=settings, timeout_seconds=5, trace=InvocationTrace()
    )
    assert isinstance(result, CallToolResult)
    assert upstream.calls == 1
    assert all(host == f"{hostname}:{upstream.port}" for host in upstream.host_headers)


async def test_transport_refuses_any_other_destination(upstream):
    settings = _settings_for(upstream)
    # A target whose endpoint does not match its approved destination.
    target = UpstreamTarget(
        endpoint=upstream.endpoint,
        destination=Destination("http", "127.0.0.1", upstream.port + 1),
        pinned_addresses=("127.0.0.1",),
    )
    trace = InvocationTrace()
    with pytest.raises(UpstreamCallError) as excinfo:
        await call_upstream_tool(
            target, "ok", {}, settings=settings, timeout_seconds=5, trace=trace
        )
    assert excinfo.value.state == "failed"
    assert excinfo.value.reason_code == "DESTINATION_MISMATCH"
    assert upstream.requests == 0


async def test_unreachable_upstream_is_failed_not_unknown():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    settings = Settings(
        app_env="test",
        upstream_allowed_destinations=[f"http://127.0.0.1:{port}"],
        upstream_allow_private_networks=True,
    )
    target = await DestinationPolicy(settings).prepare(f"http://127.0.0.1:{port}/mcp")
    with pytest.raises(UpstreamCallError) as excinfo:
        await call_upstream_tool(
            target, "ok", {}, settings=settings, timeout_seconds=5, trace=InvocationTrace()
        )
    assert excinfo.value.state == "failed"


# ---------------------------------------------------------------------------
# WP6.3 execution outcome semantics (fake persistence, real gateway handler)
# ---------------------------------------------------------------------------


class _FakeResult:
    def __init__(self, row: Any) -> None:
        self._row = row

    def one_or_none(self) -> Any:
        return self._row


class _FakeStore:
    def __init__(self, row: Any) -> None:
        self.row = row
        self.committed: list[Any] = []
        self.fail_event_types: set[str] = set()
        self.credential: Any = None


class _FakeSession:
    def __init__(self, store: _FakeStore) -> None:
        self._store = store
        self._pending: list[Any] = []

    async def __aenter__(self) -> _FakeSession:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def execute(self, statement: Any) -> _FakeResult:
        return _FakeResult(self._store.row)

    async def scalar(self, statement: Any) -> Any:
        # The only scalar lookup in the pipeline is the upstream credential (M8).
        return self._store.credential

    def add(self, entity: Any) -> None:
        self._pending.append(entity)

    async def commit(self) -> None:
        if any(
            getattr(item, "event_type", None) in self._store.fail_event_types
            for item in self._pending
        ):
            self._pending.clear()
            raise RuntimeError("simulated audit database outage")
        self._store.committed.extend(self._pending)
        self._pending.clear()


@pytest.fixture
def gateway_harness(monkeypatch):
    version = SimpleNamespace(
        id=uuid.uuid4(),
        input_schema={
            "type": "object",
            "properties": {"invoice_id": {"type": "string"}},
            "required": ["invoice_id"],
            "additionalProperties": False,
        },
        output_schema=None,
        configuration={
            "authorization": {"operation": "invoice.read", "resource_id_argument": "invoice_id"}
        },
    )
    tool = SimpleNamespace(
        id=uuid.uuid4(),
        public_name="invoice_read",
        upstream_name="read_invoice",
        description=None,
        timeout_ms=5_000,
    )
    upstream_row = SimpleNamespace(
        id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        endpoint_url="https://tools.example.com/mcp",
        credential_secret_ref=None,
    )
    store = _FakeStore((tool, version, upstream_row))
    harness = SimpleNamespace(
        store=store,
        upstream_calls=0,
        upstream_mode="ok",
        allow=True,
        committed_before_dispatch=[],
    )

    async def fake_authorize(session: Any, **kwargs: Any) -> AuthorizationResult:
        harness.authorize_kwargs = kwargs
        if harness.allow == "audit_failure":
            raise AuthorizationAuditError("simulated")
        return AuthorizationResult(
            AuthorizationDecision(
                allowed=bool(harness.allow),
                reason_code="AUTHORIZED" if harness.allow else "NO_MATCHING_ALLOW",
                permission_code="invoice.read",
                resource_type="invoice",
            ),
            evaluated_at=None,  # type: ignore[arg-type]
        )

    async def fake_call(*args: Any, **kwargs: Any) -> CallToolResult:
        harness.upstream_calls += 1
        harness.committed_before_dispatch = list(store.committed)
        trace: InvocationTrace = kwargs["trace"]
        trace.call_attempted = True
        if harness.upstream_mode == "timeout":
            raise UpstreamCallError("outcome_unknown", "UPSTREAM_TIMEOUT")
        if harness.upstream_mode == "refused":
            trace.call_not_delivered = True
            raise UpstreamCallError("failed", "UPSTREAM_NOT_DISPATCHED")
        if harness.upstream_mode == "hang":
            await asyncio.sleep(30)
        return CallToolResult(content=[TextContent(type="text", text="ok")])

    async def fake_prepare(endpoint: str) -> UpstreamTarget:
        return UpstreamTarget(
            endpoint, Destination("https", "tools.example.com", 443), ("93.184.216.34",)
        )

    monkeypatch.setattr(gateway_server, "authorize_tool_operation", fake_authorize)
    monkeypatch.setattr(gateway_server, "call_upstream_tool", fake_call)

    settings = Settings(
        app_env="test",
        upstream_allowed_destinations=["https://tools.example.com"],
        mcp_max_concurrent_calls=2,
        # The circuit breaker (M8) has its own tests; keep it out of these.
        upstream_circuit_failure_threshold=100,
    )

    def factory() -> _FakeSession:
        return _FakeSession(store)

    gateway = gateway_server.MCPGateway(lambda: factory, settings)  # type: ignore[arg-type,return-value]
    monkeypatch.setattr(gateway._destinations, "prepare", fake_prepare)
    harness.gateway = gateway
    principal = AgentPrincipal(
        organization_id=uuid.uuid4(), agent_id=uuid.uuid4(), credential_id=uuid.uuid4()
    )
    token = set_current_principal(principal)
    try:
        yield harness
    finally:
        reset_current_principal(token)


async def _invoke(harness: Any, arguments: Any = None) -> CallToolResult:
    params = SimpleNamespace(
        name="invoice_read",
        arguments={"invoice_id": "inv-1"} if arguments is None else arguments,
    )
    ctx = SimpleNamespace(request_id=7)
    return await harness.gateway.call_tool(ctx, params)


def _events(harness: Any, event_type: str) -> list[Any]:
    return [
        event
        for event in harness.store.committed
        if getattr(event, "event_type", None) == event_type
    ]


def _text(result: CallToolResult) -> str:
    return " ".join(getattr(item, "text", "") for item in result.content)


async def test_authorization_audit_failure_produces_zero_upstream_requests(gateway_harness):
    """I-5: audit persistence failure blocks dispatch."""
    gateway_harness.allow = "audit_failure"
    result = await _invoke(gateway_harness)
    assert result.is_error is True
    assert gateway_harness.upstream_calls == 0
    assert _events(gateway_harness, "tool.dispatch") == []


async def test_denied_decision_produces_zero_upstream_requests(gateway_harness):
    gateway_harness.allow = False
    result = await _invoke(gateway_harness)
    assert result.is_error is True
    assert gateway_harness.upstream_calls == 0
    assert gateway_server.MSG_NOT_AVAILABLE in _text(result)


async def test_f18_unauthorized_agent_cannot_probe_the_schema(gateway_harness):
    gateway_harness.allow = False
    result = await _invoke(gateway_harness, {"wrong": 1})
    # Same answer as a missing tool; schema validation never ran.
    assert gateway_server.MSG_NOT_AVAILABLE in _text(result)
    assert gateway_harness.authorize_kwargs["resource_id"] is None


async def test_f18_unknown_tool_and_denied_tool_are_indistinguishable(gateway_harness):
    gateway_harness.allow = False
    denied = _text(await _invoke(gateway_harness)).split(" Correlation ID")[0]
    gateway_harness.store.row = None
    missing = _text(await _invoke(gateway_harness)).split(" Correlation ID")[0]
    assert denied == missing == gateway_server.MSG_NOT_AVAILABLE


async def test_invalid_arguments_rejected_after_authorization_without_dispatch(gateway_harness):
    result = await _invoke(gateway_harness, {"invoice_id": "inv-1", "extra": True})
    assert gateway_server.MSG_INVALID_ARGUMENTS in _text(result)
    assert gateway_harness.upstream_calls == 0
    (execution,) = _events(gateway_harness, "tool.execution")
    assert execution.reason_code == "INVALID_ARGUMENTS"
    assert execution.metadata_json["execution_state"] == "not_dispatched"


async def test_f07_dispatched_state_committed_before_upstream_send(gateway_harness):
    result = await _invoke(gateway_harness)
    assert result.is_error is False
    assert gateway_harness.upstream_calls == 1
    dispatched = [
        event
        for event in gateway_harness.committed_before_dispatch
        if event.event_type == "tool.dispatch"
    ]
    assert len(dispatched) == 1
    (execution,) = _events(gateway_harness, "tool.execution")
    assert execution.outcome == "success"
    assert execution.correlation_id == dispatched[0].correlation_id
    assert result.meta == {"io.asg/correlationId": str(execution.correlation_id)}


async def test_f07_dispatch_write_failure_prevents_the_upstream_call(gateway_harness):
    gateway_harness.store.fail_event_types = {"tool.dispatch"}
    result = await _invoke(gateway_harness)
    assert gateway_harness.upstream_calls == 0
    assert gateway_server.MSG_NOT_DISPATCHED in _text(result)


async def test_f08_timeout_after_dispatch_is_outcome_unknown(gateway_harness):
    gateway_harness.upstream_mode = "timeout"
    result = await _invoke(gateway_harness)
    assert gateway_harness.upstream_calls == 1
    (execution,) = _events(gateway_harness, "tool.execution")
    assert execution.outcome == "unknown"
    assert execution.metadata_json["execution_state"] == "outcome_unknown"
    assert gateway_server.MSG_UNKNOWN in _text(result)


async def test_f08_established_non_delivery_is_failed(gateway_harness):
    gateway_harness.upstream_mode = "refused"
    result = await _invoke(gateway_harness)
    (execution,) = _events(gateway_harness, "tool.execution")
    assert execution.outcome == "failure"
    assert gateway_server.MSG_NOT_DISPATCHED in _text(result)


async def test_f08_cancellation_after_dispatch_is_recorded_as_unknown(gateway_harness):
    gateway_harness.upstream_mode = "hang"
    task = asyncio.create_task(_invoke(gateway_harness))
    for _ in range(100):
        if gateway_harness.upstream_calls:
            break
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    (execution,) = _events(gateway_harness, "tool.execution")
    assert execution.outcome == "unknown"
    assert execution.reason_code == "CANCELLED_AFTER_DISPATCH"
    assert gateway_harness.gateway._concurrency._value == 2  # slot released


async def test_f09_outcome_write_failure_reports_unknown_with_correlation_id(
    gateway_harness, caplog
):
    gateway_harness.store.fail_event_types = {"tool.execution"}
    result = await _invoke(gateway_harness)
    assert gateway_harness.upstream_calls == 1
    text = _text(result)
    assert gateway_server.MSG_UNKNOWN in text
    (dispatch,) = _events(gateway_harness, "tool.dispatch")
    assert str(dispatch.correlation_id) in text
    assert any(
        getattr(record, "event", None) == "asg.alert.outcome_write_failed"
        for record in caplog.records
    )


async def test_output_schema_mismatch_records_success_and_withholds_result(gateway_harness):
    version = gateway_harness.store.row[1]
    version.output_schema = {
        "type": "object",
        "properties": {"total": {"type": "number"}},
        "required": ["total"],
    }
    result = await _invoke(gateway_harness)
    assert gateway_server.MSG_WITHHELD in _text(result)
    (execution,) = _events(gateway_harness, "tool.execution")
    assert execution.outcome == "success"
    assert execution.reason_code == "RESULT_WITHHELD_OUTPUT_SCHEMA"


async def test_concurrency_slots_do_not_leak_after_repeated_failures(gateway_harness):
    gateway_harness.upstream_mode = "timeout"
    for _ in range(10):
        await _invoke(gateway_harness)
    assert gateway_harness.gateway._concurrency._value == 2
    gateway_harness.upstream_mode = "ok"
    assert (await _invoke(gateway_harness)).is_error is False


async def test_upstream_credential_reference_fails_closed_without_dispatch(gateway_harness):
    gateway_harness.store.row[2].credential_secret_ref = "vault://secret/upstream"
    result = await _invoke(gateway_harness)
    assert gateway_harness.upstream_calls == 0
    assert gateway_server.MSG_NOT_DISPATCHED in _text(result)
    (execution,) = _events(gateway_harness, "tool.execution")
    assert execution.reason_code == "SECRET_PROVIDER_UNAVAILABLE"


# ---------------------------------------------------------------------------
# WP6.5 schema resource bounds
# ---------------------------------------------------------------------------


def test_f10_schema_with_exponential_composition_is_rejected():
    definitions: dict[str, Any] = {}
    for level in range(5):
        definitions[f"l{level}"] = {"anyOf": [{"$ref": f"#/$defs/l{level + 1}"}] * 10}
    definitions["l5"] = {"type": "integer"}
    schema = {
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/l0"}},
        "$defs": definitions,
    }
    with pytest.raises(ToolSchemaError):
        validate_schema_definition(schema)


async def test_proxy_mode_routes_through_egress_proxy_without_local_dns(upstream, monkeypatch):
    from mcp_upstream_fixture import running_forward_proxy

    lookups = _resolve_to(monkeypatch, "10.99.99.99")  # would be refused if consulted
    hostname = "upstream.example.test"
    async with running_forward_proxy() as proxy:
        settings = Settings(
            app_env="test",
            upstream_allowed_destinations=[f"http://{hostname}:{upstream.port}"],
            upstream_egress_proxy_url=proxy.url,
        )
        target = await DestinationPolicy(settings).prepare(f"http://{hostname}:{upstream.port}/mcp")
        assert target.pinned_addresses is None
        # The test proxy resolves the name; point it at the fixture.
        monkeypatch.undo()
        real_open = asyncio.open_connection

        async def open_to_fixture(host: str, port: int, *args: Any, **kwargs: Any) -> Any:
            assert host == hostname
            return await real_open("127.0.0.1", port, *args, **kwargs)

        monkeypatch.setattr(asyncio, "open_connection", open_to_fixture)
        result = await call_upstream_tool(
            target, "ok", {}, settings=settings, timeout_seconds=5, trace=InvocationTrace()
        )
    assert isinstance(result, CallToolResult)
    assert lookups == []  # the gateway itself never resolved the upstream name
    assert proxy.targets and all(
        t.startswith(f"http://{hostname}:{upstream.port}/") for t in proxy.targets
    )
    assert upstream.calls == 1


async def test_circuit_breaker_fails_fast_after_transport_failures(gateway_harness):
    """M8 (WP8.2): repeated transport failures open the upstream's circuit."""
    from app.mcp_gateway.circuit import CircuitBreaker

    gateway_harness.gateway._circuits = CircuitBreaker(threshold=2, reset_seconds=60)
    gateway_harness.upstream_mode = "refused"
    for _ in range(2):
        await _invoke(gateway_harness)
    assert gateway_harness.upstream_calls == 2
    gateway_harness.upstream_mode = "ok"
    result = await _invoke(gateway_harness)
    assert gateway_harness.upstream_calls == 2  # failed fast, never dispatched
    assert gateway_server.MSG_NOT_DISPATCHED in _text(result)
    executions = _events(gateway_harness, "tool.execution")
    assert executions[-1].reason_code == "UPSTREAM_CIRCUIT_OPEN"
    assert gateway_harness.gateway._concurrency._value == 2


async def test_upstream_tool_errors_do_not_open_the_circuit(gateway_harness):
    from app.mcp_gateway.circuit import CircuitBreaker

    gateway_harness.gateway._circuits = CircuitBreaker(threshold=1, reset_seconds=60)
    gateway_harness.upstream_mode = "ok"
    for _ in range(3):
        assert (await _invoke(gateway_harness)).is_error is False
    assert gateway_harness.upstream_calls == 3
