"""Governed outbound MCP client (WP6.1 bounded responses, WP6.2 egress).

The gateway never lets the SDK build its own HTTP client. Every upstream
exchange uses a gateway-built ``httpx2.AsyncClient`` whose transport:

* only talks to the one approved ``(scheme, host, port)`` destination;
* in direct mode connects only to addresses that were resolved and validated
  before dispatch (Host header and TLS SNI/certificate checks keep using the
  hostname), closing the DNS-rebinding window between check and use;
* in proxy mode sends everything through the configured egress proxy, which
  performs the single DNS resolution and enforces the same address rules;
* ignores environment proxy settings, refuses redirects, requests
  ``Accept-Encoding: identity`` and rejects encoded bodies, so the counted
  bytes are the decoded bytes;
* counts body bytes while streaming and aborts at the configured limit, for
  JSON and SSE responses alike, and bounds response header size.

Tool calls go through ``ClientSession.call_tool(..., allow_input_required=True)``
so the SDK never replays a ``tools/call`` on the gateway's behalf, and the
SDK's client-side output validation (which issues an extra ``tools/list``
and trusts upstream schemas) is not used; the gateway validates against the
approved schema instead.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import ssl
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Literal

import httpcore2
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolRequest,
    CallToolRequestParams,
    CallToolResult,
    Implementation,
    InputRequiredResult,
    PaginatedRequestParams,
)
from mcp.types import Tool as MCPTool
from pydantic import TypeAdapter

from app import __version__
from app.core.config import Settings
from app.mcp_gateway.destinations import (
    Destination,
    DestinationError,
    IPAddress,
    address_violation,
    parse_destination_entry,
    parse_endpoint,
)

ExecutionState = Literal["succeeded", "failed", "outcome_unknown"]
_CLIENT_INFO = Implementation(name="ai-agent-security-gateway", version=__version__)
_STRIPPED_REQUEST_HEADERS = ("authorization", "cookie", "proxy-authorization")
_CALL_RESULT_ADAPTER: TypeAdapter[CallToolResult | InputRequiredResult] = TypeAdapter(
    CallToolResult | InputRequiredResult
)


class UpstreamEndpointError(ValueError):
    """An upstream endpoint violates gateway destination policy (pre-dispatch)."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class EgressViolation(httpx2.TransportError):
    """A response or request broke an outbound safety limit; the exchange is aborted."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


class UpstreamCallError(Exception):
    """A dispatched upstream call did not produce a relayable result."""

    def __init__(self, state: ExecutionState, reason_code: str) -> None:
        super().__init__(reason_code)
        self.state = state
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class UpstreamTarget:
    """An approved endpoint plus, in direct mode, its validated addresses."""

    endpoint: str
    destination: Destination
    pinned_addresses: tuple[str, ...] | None  # None means "via egress proxy"


@dataclass(slots=True)
class InvocationTrace:
    """What the transport observed; used to classify the execution outcome."""

    call_attempted: bool = False
    call_not_delivered: bool = False
    call_response_complete: bool = False
    call_error_response: bool = False
    violation: str | None = None
    response_bytes: int = 0
    requests: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Destination policy
# ---------------------------------------------------------------------------


class DestinationPolicy:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._allowed = frozenset(
            parse_destination_entry(entry) for entry in settings.upstream_allowed_destinations
        )
        self._allow_private = settings.upstream_allow_private_networks and settings.app_env in {
            "local",
            "test",
        }

    @property
    def uses_proxy(self) -> bool:
        return self._settings.upstream_egress_proxy_url is not None

    def check(self, endpoint: str) -> Destination:
        try:
            destination = parse_endpoint(endpoint)
        except DestinationError as exc:
            raise UpstreamEndpointError("ENDPOINT_INVALID", str(exc)) from exc
        if destination not in self._allowed:
            raise UpstreamEndpointError(
                "DESTINATION_NOT_ALLOWLISTED", "Upstream destination is not allowlisted"
            )
        if destination.host_is_ip:
            self._check_address(ipaddress.ip_address(destination.host))
        return destination

    def _check_address(self, address: IPAddress) -> None:
        reason = address_violation(address, allow_development_private=self._allow_private)
        if reason is not None:
            raise UpstreamEndpointError(reason, "Upstream resolves to a prohibited address")

    async def prepare(self, endpoint: str) -> UpstreamTarget:
        """Validate ``endpoint`` and, in direct mode, resolve and pin addresses."""
        destination = self.check(endpoint)
        if self.uses_proxy:
            # The egress proxy resolves once and enforces the address policy;
            # resolving here as well would reintroduce a check/use gap.
            return UpstreamTarget(endpoint, destination, None)
        if destination.host_is_ip:
            return UpstreamTarget(endpoint, destination, (destination.host,))
        try:
            records = await asyncio.get_running_loop().getaddrinfo(
                destination.host, destination.port, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise UpstreamEndpointError(
                "DESTINATION_UNRESOLVABLE", "Upstream host could not be resolved"
            ) from exc
        addresses: list[str] = []
        for record in records:
            try:
                address = ipaddress.ip_address(str(record[4][0]))
            except ValueError as exc:
                raise UpstreamEndpointError(
                    "ADDRESS_SCOPED", "Upstream resolves to an unsupported address"
                ) from exc
            # Every answer must pass; a mixed public/private answer is refused.
            self._check_address(address)
            if address.compressed not in addresses:
                addresses.append(address.compressed)
        if not addresses:
            raise UpstreamEndpointError("DESTINATION_UNRESOLVABLE", "Upstream has no addresses")
        return UpstreamTarget(endpoint, destination, tuple(addresses))


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------


class _PinnedNetworkBackend(httpcore2.AsyncNetworkBackend):
    """Connects only to pre-validated addresses for one exact host and port."""

    def __init__(self, destination: Destination, addresses: tuple[str, ...]) -> None:
        self._destination = destination
        self._addresses = addresses
        self._inner = httpcore2.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        requested = host.strip("[]").lower().rstrip(".")
        if requested != self._destination.host or port != self._destination.port:
            raise httpcore2.ConnectError("Connection target does not match the approved upstream")
        last_error: Exception | None = None
        for address in self._addresses:
            try:
                return await self._inner.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore2.ConnectError, httpcore2.ConnectTimeout, OSError) as exc:
                last_error = exc
        raise httpcore2.ConnectError("Upstream connection failed") from last_error

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        raise httpcore2.ConnectError("Unix sockets are not permitted for upstreams")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _ssl_context(settings: Settings) -> ssl.SSLContext:
    # A private CA bundle (WP8.2) replaces the default trust store; hostname
    # verification stays on in every mode.
    if settings.upstream_ca_bundle_file:
        return httpx2.create_ssl_context(verify=settings.upstream_ca_bundle_file, trust_env=False)
    return httpx2.create_ssl_context(trust_env=False)


def _base_transport(target: UpstreamTarget, settings: Settings) -> httpx2.AsyncHTTPTransport:
    # Each invocation gets its own client and pool: connections are never
    # shared across organizations, upstreams or credentials.
    limits = httpx2.Limits(max_connections=4, max_keepalive_connections=0)
    if target.pinned_addresses is None:
        return httpx2.AsyncHTTPTransport(
            proxy=settings.upstream_egress_proxy_url,
            verify=_ssl_context(settings),
            trust_env=False,
            retries=0,
            limits=limits,
        )
    transport = httpx2.AsyncHTTPTransport(trust_env=False, retries=0, limits=limits)
    # Replace the pool so connections go through the pinned backend. TLS keeps
    # SNI and certificate verification bound to the approved hostname.
    transport._pool = httpcore2.AsyncConnectionPool(
        ssl_context=_ssl_context(settings),
        max_connections=4,
        max_keepalive_connections=0,
        http1=True,
        http2=False,
        retries=0,
        network_backend=_PinnedNetworkBackend(target.destination, target.pinned_addresses),
    )
    return transport


def _json_method(request: httpx2.Request) -> str | None:
    header = request.headers.get("mcp-method")
    if header:
        return header
    if request.method != "POST":
        return None
    try:
        payload = json.loads(request.content)
    except (ValueError, httpx2.RequestNotRead):
        return None
    if isinstance(payload, dict):
        method = payload.get("method")
        return method if isinstance(method, str) else None
    return None


def _is_jsonrpc_error(body: bytes, content_type: str) -> bool:
    """True only for a well-formed JSON-RPC error reply (an established upstream error)."""
    candidates: list[bytes] = []
    if content_type.startswith("text/event-stream"):
        for line in body.splitlines():
            if line.startswith(b"data:"):
                candidates.append(line[5:].strip())
    else:
        candidates.append(body)
    for candidate in candidates:
        try:
            message = json.loads(candidate)
        except ValueError:
            continue
        if (
            isinstance(message, dict)
            and isinstance(message.get("error"), dict)
            and isinstance(message["error"].get("code"), int)
            and "result" not in message
        ):
            return True
    return False


class _BoundedStream(httpx2.AsyncByteStream):
    def __init__(
        self,
        inner: httpx2.AsyncByteStream,
        *,
        limit: int,
        trace: InvocationTrace,
        is_call: bool,
        content_type: str,
    ) -> None:
        self._inner = inner
        self._limit = limit
        self._trace = trace
        self._is_call = is_call
        self._content_type = content_type

    async def __aiter__(self) -> AsyncIterator[bytes]:
        received = 0
        body: list[bytes] = []
        async for chunk in self._inner:
            received += len(chunk)
            self._trace.response_bytes += len(chunk)
            if received > self._limit:
                self._trace.violation = "RESPONSE_TOO_LARGE"
                await self._inner.aclose()
                raise EgressViolation("RESPONSE_TOO_LARGE")
            if self._is_call:
                body.append(chunk)  # bounded by the limit above
            yield chunk
        if self._is_call:
            self._trace.call_response_complete = True
            self._trace.call_error_response = _is_jsonrpc_error(b"".join(body), self._content_type)

    async def aclose(self) -> None:
        await self._inner.aclose()


class GatewayTransport(httpx2.AsyncBaseTransport):
    def __init__(
        self,
        target: UpstreamTarget,
        settings: Settings,
        trace: InvocationTrace,
        *,
        credential_headers: dict[str, str] | None = None,
    ) -> None:
        self._target = target
        self._trace = trace
        # Gateway-managed upstream credentials (ADR 0011), injected just before
        # send and only on requests to the bound destination.
        self._credential_headers = dict(credential_headers or {})
        self._max_body = settings.mcp_max_response_bytes
        self._max_headers = settings.mcp_max_response_header_bytes
        self._inner = _base_transport(target, settings)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        if self._trace.violation is not None:
            # After any violation the exchange is dead; no reconnects or retries.
            raise EgressViolation(self._trace.violation)
        url = request.url
        try:
            requested = Destination(
                scheme=url.scheme,  # type: ignore[arg-type]
                host=url.host.lower().rstrip("."),
                port=url.port or (443 if url.scheme == "https" else 80),
            )
        except Exception as exc:  # pragma: no cover - httpx2 always provides these
            raise EgressViolation("DESTINATION_MISMATCH") from exc
        if requested != self._target.destination:
            self._trace.violation = "DESTINATION_MISMATCH"
            raise EgressViolation("DESTINATION_MISMATCH")
        for header in _STRIPPED_REQUEST_HEADERS:
            request.headers.pop(header, None)
        for name, value in self._credential_headers.items():
            request.headers[name] = value
        request.headers["accept-encoding"] = "identity"

        method = _json_method(request)
        self._trace.requests.append(method or request.method)
        is_call = method == "tools/call"
        if is_call:
            self._trace.call_attempted = True
        try:
            response = await self._inner.handle_async_request(request)
        except (httpx2.ConnectError, httpx2.ConnectTimeout):
            if is_call:
                self._trace.call_not_delivered = True
            raise

        violation = self._response_violation(response)
        if violation is not None:
            self._trace.violation = violation
            await response.aclose()
            raise EgressViolation(violation)
        assert isinstance(response.stream, httpx2.AsyncByteStream)
        return httpx2.Response(
            status_code=response.status_code,
            headers=response.headers,
            stream=_BoundedStream(
                response.stream,
                limit=self._max_body,
                trace=self._trace,
                is_call=is_call,
                content_type=response.headers.get("content-type", "").lower(),
            ),
            extensions=response.extensions,
            request=request,
        )

    def _response_violation(self, response: httpx2.Response) -> str | None:
        header_bytes = sum(len(key) + len(value) + 4 for key, value in response.headers.raw)
        if header_bytes > self._max_headers:
            return "RESPONSE_HEADERS_TOO_LARGE"
        if 300 <= response.status_code < 400:
            return "REDIRECT_REFUSED"
        encoding = response.headers.get("content-encoding", "identity").strip().lower()
        if encoding not in {"", "identity"}:
            return "ENCODED_RESPONSE_REFUSED"
        length = response.headers.get("content-length")
        if length is not None:
            try:
                if int(length) > self._max_body:
                    return "RESPONSE_TOO_LARGE"
            except ValueError:
                return "RESPONSE_MALFORMED"
        return None

    async def aclose(self) -> None:
        await self._inner.aclose()


@asynccontextmanager
async def _connected_client(
    target: UpstreamTarget,
    settings: Settings,
    trace: InvocationTrace,
    *,
    timeout_seconds: float,
    credential_headers: dict[str, str] | None = None,
) -> AsyncIterator[Client]:
    http_client = httpx2.AsyncClient(
        transport=GatewayTransport(target, settings, trace, credential_headers=credential_headers),
        trust_env=False,
        follow_redirects=False,
        timeout=httpx2.Timeout(timeout_seconds),
        headers={
            "accept-encoding": "identity",
            "user-agent": f"ai-agent-security-gateway/{__version__}",
        },
    )
    async with http_client:
        transport = streamable_http_client(
            target.endpoint,
            http_client=http_client,
            max_sse_event_size=settings.mcp_max_response_bytes,
        )
        async with Client(transport, cache=None, client_info=_CLIENT_INFO) as client:
            yield client


def _contains(exc: BaseException, kind: type[BaseException]) -> bool:
    if isinstance(exc, kind):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return any(_contains(inner, kind) for inner in exc.exceptions)
    cause = exc.__cause__ or exc.__context__
    return cause is not None and cause is not exc and _contains(cause, kind)


def classify_failure(trace: InvocationTrace, exc: BaseException | None) -> UpstreamCallError:
    """Map an aborted exchange to an execution state.

    ``failed`` is used only when non-execution or an upstream error is
    established; anything after the ``tools/call`` request may have reached
    the upstream is ``outcome_unknown``.
    """
    if not trace.call_attempted or trace.call_not_delivered:
        return UpstreamCallError("failed", trace.violation or "UPSTREAM_NOT_DISPATCHED")
    if trace.violation is not None:
        return UpstreamCallError("outcome_unknown", trace.violation)
    if exc is not None and _contains(exc, MCPError) and trace.call_error_response:
        return UpstreamCallError("failed", "UPSTREAM_PROTOCOL_ERROR")
    if exc is not None and _contains(exc, TimeoutError):
        return UpstreamCallError("outcome_unknown", "UPSTREAM_TIMEOUT")
    if trace.call_response_complete:
        return UpstreamCallError("outcome_unknown", "UPSTREAM_RESPONSE_MALFORMED")
    return UpstreamCallError("outcome_unknown", "UPSTREAM_RESPONSE_INCOMPLETE")


async def call_upstream_tool(
    target: UpstreamTarget,
    upstream_tool_name: str,
    arguments: dict[str, Any],
    *,
    settings: Settings,
    timeout_seconds: float,
    trace: InvocationTrace,
    credential_headers: dict[str, str] | None = None,
) -> CallToolResult:
    """Call an approved remote MCP tool once, with a total deadline.

    Raises ``UpstreamCallError`` carrying the execution state on any failure.
    ``asyncio.CancelledError`` propagates; callers classify it with ``trace``.
    """
    try:
        async with asyncio.timeout(timeout_seconds):
            async with _connected_client(
                target,
                settings,
                trace,
                timeout_seconds=timeout_seconds,
                credential_headers=credential_headers,
            ) as client:
                # send_request (not session.call_tool): the SDK must neither
                # replay input_required rounds nor validate output against the
                # upstream's own, untrusted schema via an extra tools/list.
                result = await client.session.send_request(
                    CallToolRequest(
                        params=CallToolRequestParams(name=upstream_tool_name, arguments=arguments)
                    ),
                    _CALL_RESULT_ADAPTER,
                )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        raise classify_failure(trace, exc) from None
    if isinstance(result, InputRequiredResult):
        # Multi-round-trip input is not relayed until a reviewed design exists.
        raise UpstreamCallError("failed", "INPUT_REQUIRED_UNSUPPORTED")
    if not isinstance(result, CallToolResult):
        raise UpstreamCallError("outcome_unknown", "UPSTREAM_RESULT_MALFORMED")
    return result


@dataclass(frozen=True, slots=True)
class DiscoveryListing:
    tools: list[MCPTool]
    complete: bool  # False if the listing was cut at the configured maximum


async def discover_upstream_tools(
    endpoint: str,
    settings: Settings,
    *,
    target: UpstreamTarget | None = None,
    credential_headers: dict[str, str] | None = None,
) -> DiscoveryListing:
    """Return upstream tool definitions as untrusted proposals.

    Follows ``nextCursor`` until the listing ends or
    ``TOOL_DISCOVERY_MAX_TOOLS`` is reached, under one total deadline and the
    same egress and response limits as tool calls. Nothing is written to the
    approved registry or activated here.
    """
    target = target or await DestinationPolicy(settings).prepare(endpoint)
    trace = InvocationTrace()
    timeout = settings.mcp_max_timeout_seconds
    maximum = settings.tool_discovery_max_tools
    tools: list[MCPTool] = []
    complete = True
    try:
        async with asyncio.timeout(timeout):
            async with _connected_client(
                target,
                settings,
                trace,
                timeout_seconds=timeout,
                credential_headers=credential_headers,
            ) as c:
                cursor: str | None = None
                seen_cursors: set[str] = set()
                while True:
                    listing = await c.session.list_tools(
                        params=PaginatedRequestParams(cursor=cursor) if cursor else None
                    )
                    tools.extend(listing.tools)
                    cursor = listing.next_cursor
                    if len(tools) >= maximum:
                        complete = cursor is None and len(tools) == maximum
                        tools = tools[:maximum]
                        break
                    if not cursor:
                        break
                    if cursor in seen_cursors:  # a looping upstream is cut off
                        complete = False
                        break
                    seen_cursors.add(cursor)
    except Exception as exc:
        raise UpstreamCallError("failed", trace.violation or "DISCOVERY_FAILED") from exc
    return DiscoveryListing(tools=tools, complete=complete)
