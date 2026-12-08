"""A controllable local MCP upstream for gateway tests (WP6.4).

``ControlledUpstream`` serves a real MCP SDK server over real HTTP (uvicorn on
127.0.0.1) and counts every tool call it receives. Raw-HTTP modes bypass the
SDK to produce responses a well-behaved server never would: oversized,
compressed, endless SSE, slow-drip, redirects and malformed JSON.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import socket
from collections.abc import AsyncIterator
from typing import Any

import uvicorn
from mcp.server import Server
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import (
    CallToolResult,
    InputRequiredResult,
    ListToolsResult,
    TextContent,
    Tool,
)
from starlette.types import Receive, Scope, Send

RAW_MODES = {
    "oversize_chunked",
    "oversize_declared",
    "gzip",
    "endless_sse",
    "slow_drip",
    "redirect",
    "malformed_json",
    "huge_headers",
}


class ControlledUpstream:
    def __init__(self) -> None:
        self.mode = "ok"
        self.calls = 0
        self.list_calls = 0
        self.requests = 0
        self.oversize_bytes = 4 * 1024 * 1024
        self.delay_seconds = 0.0
        self.structured: dict[str, Any] | None = None
        self.last_arguments: dict[str, Any] | None = None
        self.port = 0
        # Tool listing served to discovery; tests replace entries to simulate drift.
        self.tool_definitions: list[Tool] = [
            Tool(name=name, input_schema={"type": "object"}) for name in ("ok", "read")
        ]
        self.page_size = 0
        # When set, every request must carry exactly this Authorization value (M8).
        self.required_authorization: str | None = None
        self.unauthorized = 0
        self.host_headers: list[str] = []
        self.request_headers: list[dict[str, str]] = []
        self._sdk_app = self._build_sdk_app()

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _build_sdk_app(self) -> Any:
        async def call_tool(ctx: Any, params: Any) -> CallToolResult | InputRequiredResult:
            self.calls += 1
            self.last_arguments = dict(params.arguments or {})
            if self.delay_seconds:
                await asyncio.sleep(self.delay_seconds)
            if self.mode == "input_required":
                return InputRequiredResult(request_state="opaque-upstream-state")
            if self.mode == "oversize":
                return CallToolResult(
                    content=[TextContent(type="text", text="x" * self.oversize_bytes)]
                )
            if self.mode == "tool_error":
                return CallToolResult(
                    content=[TextContent(type="text", text="upstream refused")], is_error=True
                )
            return CallToolResult(
                content=[TextContent(type="text", text="ok")],
                structured_content=self.structured,
            )

        async def list_tools(ctx: Any, params: Any) -> ListToolsResult:
            self.list_calls += 1
            # Paged when page_size is set, to exercise discovery pagination.
            start = int(params.cursor) if params is not None and params.cursor else 0
            size = self.page_size or len(self.tool_definitions) or 1
            page = self.tool_definitions[start : start + size]
            following = start + size
            return ListToolsResult(
                tools=page,
                next_cursor=str(following) if following < len(self.tool_definitions) else None,
            )

        server = Server("controlled-upstream", on_list_tools=list_tools, on_call_tool=call_tool)
        return server.streamable_http_app(
            streamable_http_path="/mcp",
            stateless_http=True,
            json_response=True,
            host="127.0.0.1",
            # Tests connect with arbitrary Host names to prove address pinning.
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            self.requests += 1
            headers = {
                key.decode("latin-1").lower(): value.decode("latin-1")
                for key, value in scope.get("headers", [])
            }
            self.request_headers.append(headers)
            self.host_headers.append(headers.get("host", ""))
            if (
                self.required_authorization is not None
                and headers.get("authorization") != self.required_authorization
            ):
                self.unauthorized += 1
                body = b'{"error":"unauthorized"}'
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"www-authenticate", b"Bearer"),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
            if self.mode in RAW_MODES:
                body = b""
                while True:
                    message = await receive()
                    body += message.get("body", b"")
                    if not message.get("more_body"):
                        break
                try:
                    payload = json.loads(body or b"{}")
                except ValueError:
                    payload = {}
                if payload.get("method") == "tools/call":
                    self.calls += 1
                await self._raw(send, payload)
                return
        await self._sdk_app(scope, receive, send)

    async def _raw(self, send: Send, payload: dict[str, Any]) -> None:
        # Handshake/discovery requests get a valid answer so the raw behaviour
        # is exercised on the tools/call response itself.
        method = payload.get("method")
        if "id" not in payload:  # notification
            await send({"type": "http.response.start", "status": 202, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        if method in {"initialize", "server/discover"}:
            await self._json(send, _handshake(payload))
            return
        if method != "tools/call":
            await self._json(send, {"jsonrpc": "2.0", "id": payload.get("id"), "result": {}})
            return
        mode = self.mode
        if mode == "redirect":
            await send(
                {
                    "type": "http.response.start",
                    "status": 307,
                    "headers": [(b"location", f"{self.origin}/elsewhere".encode())],
                }
            )
            await send({"type": "http.response.body", "body": b""})
        elif mode == "gzip":
            body = gzip.compress(json.dumps(_tool_result(payload, "x" * 2_000_000)).encode())
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-encoding", b"gzip"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
        elif mode == "oversize_declared":
            body = json.dumps(_tool_result(payload, "x" * self.oversize_bytes)).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
        elif mode == "oversize_chunked":
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            chunk = b"x" * 65_536
            with contextlib.suppress(Exception):
                await send(
                    {
                        "type": "http.response.body",
                        "body": b'{"jsonrpc":"2.0","id":',
                        "more_body": True,
                    }
                )
                for _ in range(self.oversize_bytes // len(chunk)):
                    await send({"type": "http.response.body", "body": chunk, "more_body": True})
                await send({"type": "http.response.body", "body": b""})
        elif mode == "endless_sse":
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"text/event-stream")],
                }
            )
            notification = {
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {"level": "info", "data": "y" * 8_192},
            }
            event = b"event: message\ndata: " + json.dumps(notification).encode() + b"\n\n"
            with contextlib.suppress(Exception):
                while True:
                    await send({"type": "http.response.body", "body": event, "more_body": True})
                    await asyncio.sleep(0)
        elif mode == "slow_drip":
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            with contextlib.suppress(Exception):
                while True:
                    await send({"type": "http.response.body", "body": b" ", "more_body": True})
                    await asyncio.sleep(0.05)
        elif mode == "huge_headers":
            headers = [(b"content-type", b"application/json")] + [
                (f"x-filler-{index}".encode(), b"z" * 1_000) for index in range(60)
            ]
            await send({"type": "http.response.start", "status": 200, "headers": headers})
            await send(
                {
                    "type": "http.response.body",
                    "body": json.dumps(_tool_result(payload, "ok")).encode(),
                }
            )
        elif mode == "malformed_json":
            await self._json(send, None, raw=b'{"jsonrpc":"2.0","id":')

    @staticmethod
    async def _json(send: Send, payload: Any, raw: bytes | None = None) -> None:
        body = raw if raw is not None else json.dumps(payload).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def _tool_result(payload: dict[str, Any], text: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": payload.get("id"),
        "result": {"content": [{"type": "text", "text": text}], "isError": False},
    }


def _handshake(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("method") == "server/discover":
        return {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "error": {"code": -32601, "message": "Method not found"},
        }
    params = payload.get("params") or {}
    return {
        "jsonrpc": "2.0",
        "id": payload.get("id"),
        "result": {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "raw-upstream", "version": "1"},
        },
    }


@contextlib.asynccontextmanager
async def running_upstream() -> AsyncIterator[ControlledUpstream]:
    upstream = ControlledUpstream()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    upstream.port = sock.getsockname()[1]
    config = uvicorn.Config(upstream, log_level="critical", lifespan="on", ws="none")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    for _ in range(500):
        if server.started:
            break
        await asyncio.sleep(0.01)
    try:
        yield upstream
    finally:
        server.should_exit = True
        server.force_exit = True
        with contextlib.suppress(Exception):
            await asyncio.wait_for(task, timeout=5)
        sock.close()


class ForwardProxy:
    """Minimal plain-HTTP forward proxy that records the targets it relays."""

    def __init__(self) -> None:
        self.targets: list[str] = []
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            request_line, rest = head.split(b"\r\n", 1)
            method, target, version = request_line.decode("latin-1").split(" ")
            self.targets.append(target)
            from urllib.parse import urlsplit

            parsed = urlsplit(target)
            upstream_reader, upstream_writer = await asyncio.open_connection(
                parsed.hostname, parsed.port or 80
            )
            origin_form = parsed.path or "/"
            upstream_writer.write(f"{method} {origin_form} {version}\r\n".encode() + rest)
            await upstream_writer.drain()

            async def pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
                with contextlib.suppress(Exception):
                    while data := await source.read(65_536):
                        sink.write(data)
                        await sink.drain()
                with contextlib.suppress(Exception):
                    sink.close()

            await asyncio.gather(pipe(reader, upstream_writer), pipe(upstream_reader, writer))
        except Exception:
            writer.close()


@contextlib.asynccontextmanager
async def running_forward_proxy() -> AsyncIterator[ForwardProxy]:
    proxy = ForwardProxy()
    server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
    proxy.port = server.sockets[0].getsockname()[1]
    try:
        yield proxy
    finally:
        server.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(server.wait_closed(), timeout=2)
