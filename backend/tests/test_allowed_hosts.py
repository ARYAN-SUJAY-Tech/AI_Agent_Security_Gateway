"""MCP Host/Origin allowlists accept an authority with or without its default port."""

import asyncio

import pytest
from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from starlette.requests import Request

from app.main import expand_default_ports


def test_default_ports_are_equivalent() -> None:
    hosts, origins = expand_default_ports(
        [
            "gw.example.com:443",
            "plain.example.com",
            "[::1]:443",
            "127.0.0.1:*",
            "alt.example.com:8443",
        ],
        ["https://console.example.com:443", "https://app.example.com", "http://x.example:80"],
    )
    assert {"gw.example.com:443", "gw.example.com"} <= set(hosts)
    assert {"plain.example.com", "plain.example.com:443", "plain.example.com:80"} <= set(hosts)
    assert {"[::1]:443", "[::1]"} <= set(hosts)
    assert "127.0.0.1:*" in hosts
    # A non-default port is never widened.
    assert "alt.example.com:8443" in hosts and "alt.example.com" not in hosts
    assert {"https://console.example.com:443", "https://console.example.com"} <= set(origins)
    assert "https://app.example.com" in origins
    assert "http://x.example" in origins


@pytest.mark.parametrize(
    ("host", "origin", "status"),
    [
        ("gw.example.com", None, None),
        ("gw.example.com:443", None, None),
        ("gw.example.com", "https://gw.example.com", None),
        ("evil.example.com", None, 421),
        ("gw.example.com:8443", None, 421),
        ("gw.example.com", "https://evil.example.com", 403),
    ],
)
def test_sdk_transport_check_behind_tls(host: str, origin: str | None, status: int | None) -> None:
    """The expanded lists, as fed to the SDK's own DNS-rebinding check."""
    hosts, origins = expand_default_ports(["gw.example.com:443"], ["https://gw.example.com:443"])
    middleware = TransportSecurityMiddleware(
        TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins
        )
    )
    headers = [(b"host", host.encode()), (b"content-type", b"application/json")]
    if origin:
        headers.append((b"origin", origin.encode()))
    request = Request({"type": "http", "method": "POST", "path": "/mcp/", "headers": headers})
    response = asyncio.run(middleware.validate_request(request, is_post=True))
    assert (response.status_code if response else None) == status
