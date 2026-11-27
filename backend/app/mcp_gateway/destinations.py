"""Upstream destination parsing and address policy (WP6.2).

This module has no settings, network or SDK dependency so that configuration
validation, the outbound client and the egress-proxy renderer share exactly
one interpretation of a destination.

A destination is an exact ``(scheme, host, port)`` triple. Hosts are
canonical: lower-case ASCII (IDNs must be configured in punycode), no
trailing dot, no userinfo, and numeric hosts only in strict dotted-quad or
IPv6 form. Ambiguous numeric forms such as ``127.1``, ``0x7f000001`` or
``2130706433`` are rejected instead of being interpreted.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

Scheme = Literal["http", "https"]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_DEFAULT_PORTS: dict[str, int] = {"https": 443, "http": 80}
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_LABEL = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$")
_FORBIDDEN_URL_CHARACTERS = re.compile(r"[\x00-\x20\x7f\\]")

# Never reachable, even with the development private-network exception.
_ALWAYS_BLOCKED = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",  # "this network" / unspecified
        "100.64.0.0/10",  # shared address space (CGNAT)
        "169.254.0.0/16",  # link-local, including cloud metadata 169.254.169.254
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # TEST-NET-1
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # TEST-NET-2
        "203.0.113.0/24",  # TEST-NET-3
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, including broadcast
        "100.100.100.200/32",  # Alibaba Cloud metadata
        "::/128",  # unspecified
        "::ffff:0:0/96",  # IPv4-mapped IPv6
        "64:ff9b::/96",  # NAT64 well-known prefix (can embed internal IPv4)
        "64:ff9b:1::/48",  # NAT64 local-use prefix
        "100::/64",  # discard-only
        "2001::/32",  # Teredo (embeds IPv4)
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4 (embeds IPv4)
        "fd00:ec2::254/128",  # AWS IPv6 metadata
        "fe80::/10",  # link-local
        "fec0::/10",  # deprecated site-local
        "ff00::/8",  # multicast
    )
)

# Reachable only when the development-only private-network exception is on.
_DEVELOPMENT_PRIVATE = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
    )
)


class DestinationError(ValueError):
    """A destination or endpoint violates the gateway destination policy."""


@dataclass(frozen=True, slots=True)
class Destination:
    scheme: Scheme
    host: str
    port: int

    @property
    def host_is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


def canonical_host(raw: str) -> str:
    """Return the canonical form of ``raw`` or raise ``DestinationError``."""
    if not raw or len(raw) > 253:
        raise DestinationError("Destination host is empty or too long")
    if any(ord(character) > 127 for character in raw):
        raise DestinationError("Destination host must be ASCII (configure IDNs in punycode)")
    host = raw.lower()
    if host.endswith("."):
        host = host[:-1]
    if ":" in host:
        if "%" in host:
            raise DestinationError("IPv6 zone identifiers are not permitted")
        try:
            return ipaddress.IPv6Address(host).compressed
        except ValueError as exc:
            raise DestinationError("Destination IPv6 literal is invalid") from exc
    labels = host.split(".")
    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        # Anything whose final label is numeric is an IPv4 attempt. Accept only
        # the strict dotted-quad spelling to avoid resolver-specific parsing.
        try:
            address = ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise DestinationError("Ambiguous or invalid numeric host form") from exc
        if str(address) != host:
            raise DestinationError("Ambiguous or invalid numeric host form")
        return host
    if not all(_LABEL.fullmatch(label) for label in labels):
        raise DestinationError("Destination host contains invalid DNS labels")
    return host


def _split(url: str) -> tuple[Scheme, str, int, str]:
    if _FORBIDDEN_URL_CHARACTERS.search(url):
        raise DestinationError("URL contains whitespace, control or backslash characters")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise DestinationError("Only http and https destinations are supported")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise DestinationError("Userinfo is not permitted in destinations")
    if parsed.query or parsed.fragment or url.endswith(("?", "#")):
        raise DestinationError("Query strings and fragments are not permitted")
    if not parsed.hostname:
        raise DestinationError("Destination host is missing")
    try:
        port = parsed.port
    except ValueError as exc:
        raise DestinationError("Destination port is invalid") from exc
    if port is None:
        if parsed.netloc.endswith(":"):
            raise DestinationError("Destination port is empty")
        port = _DEFAULT_PORTS[scheme]
    if not 1 <= port <= 65535:
        raise DestinationError("Destination port is out of range")
    return scheme, canonical_host(parsed.hostname), port, parsed.path  # type: ignore[return-value]


def parse_destination_entry(entry: str) -> Destination:
    """Parse an allowlist entry such as ``https://mcp.vendor.example`` or
    ``http://127.0.0.1:9100``. Entries name an origin only (no path)."""
    scheme, host, port, path = _split(entry.strip())
    if path not in {"", "/"}:
        raise DestinationError("Destination allowlist entries must not include a path")
    return Destination(scheme=scheme, host=host, port=port)


def parse_endpoint(url: str) -> Destination:
    """Parse a stored upstream endpoint URL into its exact destination."""
    scheme, host, port, _path = _split(url)
    return Destination(scheme=scheme, host=host, port=port)


def address_violation(address: IPAddress, *, allow_development_private: bool) -> str | None:
    """Return a reason code if ``address`` must not be contacted, else ``None``."""
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id:
        return "ADDRESS_SCOPED"
    if any(address in network for network in _ALWAYS_BLOCKED):
        return "ADDRESS_PROHIBITED"
    if address.is_global and not (
        address.is_multicast or address.is_reserved or address.is_unspecified
    ):
        return None
    if allow_development_private and any(address in network for network in _DEVELOPMENT_PRIVATE):
        return None
    return "ADDRESS_NOT_GLOBAL"
