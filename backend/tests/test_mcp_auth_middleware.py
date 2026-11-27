import pytest

from app.mcp_gateway.auth_middleware import MCPAgentAuthenticationMiddleware


@pytest.mark.asyncio
async def test_mcp_auth_middleware_rejects_missing_bearer_before_dispatch():
    dispatched = False

    async def downstream(scope, receive, send):
        nonlocal dispatched
        dispatched = True

    middleware = MCPAgentAuthenticationMiddleware(downstream, lambda: None)
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    await middleware(
        {"type": "http", "method": "POST", "path": "/mcp", "headers": []},
        receive,
        send,
    )

    assert dispatched is False
    assert sent[0]["status"] == 401
    assert (b"www-authenticate", b"Bearer") in sent[0]["headers"]
