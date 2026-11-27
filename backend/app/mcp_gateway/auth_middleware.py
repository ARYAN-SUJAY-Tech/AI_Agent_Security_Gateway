from __future__ import annotations

from collections.abc import Callable

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.mcp_gateway.context import reset_current_principal, set_current_principal
from app.services.credentials import authenticate_agent_token


class MCPAgentAuthenticationMiddleware:
    """Authenticate every HTTP exchange on the mounted MCP endpoint.

    This pure ASGI middleware preserves ContextVar propagation into the SDK's
    request handlers and revalidates the opaque credential on every exchange.
    """

    def __init__(
        self,
        app: ASGIApp,
        session_factory_provider: Callable[[], async_sessionmaker[AsyncSession] | None],
    ) -> None:
        self.app = app
        self.session_factory_provider = session_factory_provider

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        scheme, separator, token = authorization.partition(" ")
        if not separator or scheme.lower() != "bearer" or not token or token.strip() != token:
            await self._unauthorized(send)
            return

        session_factory = self.session_factory_provider()
        if session_factory is None:
            response = JSONResponse(
                status_code=503,
                content={"error": {"code": "AUTHENTICATION_UNAVAILABLE"}},
            )
            await response(scope, receive, send)
            return

        try:
            async with session_factory() as session:
                principal = await authenticate_agent_token(session, token)
        except HTTPException:
            await self._unauthorized(send)
            return
        except Exception:
            response = JSONResponse(
                status_code=503,
                content={"error": {"code": "AUTHENTICATION_UNAVAILABLE"}},
            )
            await response(scope, receive, send)
            return

        context_token = set_current_principal(principal)
        try:
            await self.app(scope, receive, send)
        finally:
            reset_current_principal(context_token)

    @staticmethod
    async def _unauthorized(send: Send) -> None:
        import json

        body = json.dumps(
            {"error": {"code": "INVALID_AGENT_CREDENTIAL"}},
            separators=(",", ":"),
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"www-authenticate", b"Bearer"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})
