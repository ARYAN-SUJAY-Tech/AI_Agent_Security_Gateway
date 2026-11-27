"""Deployment check: egress from the gateway container is enforced (WP6.2/WP8.2).

Run inside the api container:

    docker compose exec -T api python - < deploy/egress/verify_egress.py

Exit status is non-zero if any expectation fails. Expectations:

* a direct TCP connection to the internet (bypassing the proxy) fails;
* the proxy refuses destinations outside UPSTREAM_ALLOWED_DESTINATIONS,
  allowlisted hosts on other ports, metadata/loopback/internal addresses and
  other containers;
* the proxy accepts each allowlisted HTTPS destination (CONNECT 200), when
  the host has internet access.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from urllib.parse import urlsplit

PROXY = urlsplit(os.environ.get("UPSTREAM_EGRESS_PROXY_URL", "http://egress-proxy:3128"))
TIMEOUT = 5.0
failures: list[str] = []


def check(label: str, ok: bool, detail: str) -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {label}: {detail}")
    if not ok:
        failures.append(label)


def direct_connect(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return "connected"
    except OSError as exc:
        return f"blocked ({type(exc).__name__}: {exc})"


def proxy_connect(target: str) -> int | None:
    try:
        with socket.create_connection((PROXY.hostname, PROXY.port or 3128), timeout=TIMEOUT) as s:
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            status_line = s.recv(256).split(b"\r\n", 1)[0].decode("latin-1")
            return int(status_line.split()[1])
    except (OSError, ValueError, IndexError):
        return None


result = direct_connect("1.1.1.1", 443)
check("direct egress to 1.1.1.1:443 bypassing the proxy", result != "connected", result)
result = direct_connect("2606:4700:4700::1111", 443)
check("direct egress over IPv6 bypassing the proxy", result != "connected", result)

for target in (
    "www.example.org:443",  # not allowlisted
    "169.254.169.254:80",  # cloud metadata
    "169.254.169.254:443",
    "127.0.0.1:3128",  # proxy loopback
    "postgres:5432",  # another container
    "10.0.0.1:443",
):
    status = proxy_connect(target)
    check(f"proxy refuses CONNECT {target}", status not in (200, None), f"status={status}")

allowed = json.loads(os.environ.get("UPSTREAM_ALLOWED_DESTINATIONS", "[]") or "[]")
for entry in allowed:
    parsed = urlsplit(entry)
    if parsed.scheme != "https" or not parsed.hostname:
        continue
    port = parsed.port or 443
    status = proxy_connect(f"{parsed.hostname}:{port}")
    check(f"proxy allows CONNECT {parsed.hostname}:{port}", status == 200, f"status={status}")
    other = proxy_connect(f"{parsed.hostname}:22")
    check(f"proxy refuses {parsed.hostname}:22", other not in (200, None), f"status={other}")

print(f"\n{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
