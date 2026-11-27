"""Unit tests for Milestone 6 hardening primitives (WP6.2, WP6.5)."""

from __future__ import annotations

import ipaddress
import uuid

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings
from app.mcp_gateway.cursors import CursorCodec, InvalidCursorError
from app.mcp_gateway.destinations import (
    Destination,
    DestinationError,
    address_violation,
    canonical_host,
    parse_destination_entry,
    parse_endpoint,
)
from app.mcp_gateway.schemas import (
    MAX_COMPOSITION_BRANCHES,
    ToolSchemaError,
    validate_schema_definition,
    validate_tool_arguments,
)

# ---------------------------------------------------------------------------
# Destination parsing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ("https://MCP.Vendor.Example", Destination("https", "mcp.vendor.example", 443)),
        ("https://mcp.vendor.example.:443/", Destination("https", "mcp.vendor.example", 443)),
        ("https://mcp.vendor.example:8443", Destination("https", "mcp.vendor.example", 8443)),
        ("http://127.0.0.1:9100", Destination("http", "127.0.0.1", 9100)),
        ("https://[2001:4860::8888]", Destination("https", "2001:4860::8888", 443)),
    ],
)
def test_destination_entries_are_canonical(entry, expected):
    assert parse_destination_entry(entry) == expected


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://user:pass@mcp.vendor.example/mcp",  # userinfo
        "https://mcp.vendor.example@evil.example/mcp",  # userinfo confusion
        "https://mcp.vendor.example/mcp?x=1",  # query
        "https://mcp.vendor.example/mcp#frag",  # fragment
        "ftp://mcp.vendor.example/",  # scheme
        "https://127.1/mcp",  # short IPv4
        "https://0x7f000001/mcp",  # hex IPv4
        "https://2130706433/mcp",  # decimal IPv4
        "https://0177.0.0.1/mcp",  # octal IPv4
        "https://127.0.0.01/mcp",  # leading zero
        "https://example.123/mcp",  # numeric TLD
        "https://[fe80::1%25eth0]/mcp",  # IPv6 zone
        "https://exämple.com/mcp",  # non-ASCII (must be punycode)
        "https://mcp.vendor.example:0/mcp",  # port out of range
        "https://mcp.vendor.example:/mcp",  # empty port
        "https://mcp vendor.example/mcp",  # whitespace
        "https://mcp.vendor.example\\@evil/mcp",  # backslash
        "https://under_score.example/mcp",  # invalid label
    ],
)
def test_ambiguous_or_unsafe_endpoints_are_rejected(endpoint):
    with pytest.raises(DestinationError):
        parse_endpoint(endpoint)


def test_allowlist_entries_must_not_have_paths():
    with pytest.raises(DestinationError):
        parse_destination_entry("https://mcp.vendor.example/mcp")


def test_punycode_hosts_are_accepted():
    assert canonical_host("xn--exmple-cua.com") == "xn--exmple-cua.com"


@pytest.mark.parametrize(
    ("address", "development", "allowed"),
    [
        ("93.184.216.34", False, True),
        ("2606:2800:220:1:248:1893:25c8:1946", False, True),
        ("127.0.0.1", False, False),
        ("127.0.0.1", True, True),
        ("10.2.3.4", True, True),
        ("fd12:3456::1", True, True),
        ("169.254.169.254", True, False),
        ("fd00:ec2::254", True, False),
        ("100.64.0.1", True, False),
        ("0.0.0.0", True, False),
        ("224.0.0.1", True, False),
        ("255.255.255.255", True, False),
        ("::ffff:127.0.0.1", True, False),
        ("64:ff9b::7f00:1", True, False),
        ("2002:7f00:1::", True, False),
        ("fe80::1", True, False),
        ("192.0.2.10", False, False),
    ],
)
def test_address_policy(address, development, allowed):
    reason = address_violation(ipaddress.ip_address(address), allow_development_private=development)
    assert (reason is None) is allowed


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def _production(**overrides):
    values = {
        "app_env": "production",
        "mcp_allowed_hosts": ["gateway.example.com:443"],
        "mcp_allowed_origins": ["https://console.example.com"],
        "upstream_egress_proxy_url": "http://egress-proxy:3128",
        "mcp_cursor_secret": "c" * 40,
        "upstream_allowed_destinations": ["https://mcp.vendor.example"],
    }
    values.update(overrides)
    return Settings(**values)


def test_valid_production_settings():
    settings = _production()
    assert settings.upstream_egress_proxy_url == "http://egress-proxy:3128"


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"upstream_egress_proxy_url": None}, "UPSTREAM_EGRESS_PROXY_URL"),
        ({"mcp_cursor_secret": None}, "MCP_CURSOR_SECRET"),
        ({"mcp_cursor_secret": "short"}, "MCP_CURSOR_SECRET"),
        ({"upstream_allowed_destinations": ["http://mcp.vendor.example"]}, "Plain-HTTP"),
        ({"upstream_allowed_destinations": ["https://0x7f.1"]}, "Invalid upstream destination"),
        ({"upstream_allowed_hosts": ["mcp.vendor.example"]}, "UPSTREAM_ALLOWED_DESTINATIONS"),
        ({"upstream_egress_proxy_url": "http://u:p@proxy:3128"}, "credentials"),
    ],
)
def test_production_settings_refuse_unsafe_egress(overrides, message):
    with pytest.raises(ValidationError, match=message):
        _production(**overrides)


def test_stale_threshold_must_exceed_maximum_timeout():
    with pytest.raises(ValidationError, match="INVOCATION_STALE_AFTER_SECONDS"):
        Settings(mcp_max_timeout_seconds=60, invocation_stale_after_seconds=60)


# ---------------------------------------------------------------------------
# Cursors
# ---------------------------------------------------------------------------


def test_cursor_round_trip_and_binding():
    codec = CursorCodec(SecretStr("k" * 40))
    org, agent = uuid.uuid4(), uuid.uuid4()
    cursor = codec.encode(organization_id=org, agent_id=agent, after="tool_b")
    assert codec.decode(cursor, organization_id=org, agent_id=agent) == "tool_b"
    with pytest.raises(InvalidCursorError):
        codec.decode(cursor, organization_id=uuid.uuid4(), agent_id=agent)  # other tenant
    with pytest.raises(InvalidCursorError):
        codec.decode(cursor, organization_id=org, agent_id=uuid.uuid4())  # other agent
    with pytest.raises(InvalidCursorError):
        CursorCodec(SecretStr("z" * 40)).decode(cursor, organization_id=org, agent_id=agent)


@pytest.mark.parametrize("cursor", ["", "abc", "a.b.c", "x" * 2_000, "eyJ2IjoxfQ.AAAA"])
def test_malformed_cursors_are_rejected(cursor):
    with pytest.raises(InvalidCursorError):
        CursorCodec(None).decode(cursor, organization_id=uuid.uuid4(), agent_id=uuid.uuid4())


def test_tampered_cursor_is_rejected():
    codec = CursorCodec(None)
    org, agent = uuid.uuid4(), uuid.uuid4()
    payload, signature = codec.encode(organization_id=org, agent_id=agent, after="a").split(".")
    forged = payload[:-2] + ("A" if payload[-2] != "A" else "B") + payload[-1]
    with pytest.raises(InvalidCursorError):
        codec.decode(f"{forged}.{signature}", organization_id=org, agent_id=agent)


# ---------------------------------------------------------------------------
# Schema bounds
# ---------------------------------------------------------------------------


def test_reasonable_schema_with_local_refs_is_accepted():
    schema = {
        "type": "object",
        "$defs": {"id": {"type": "string", "pattern": "^[a-z0-9-]{1,64}$"}},
        "properties": {
            "invoice_id": {"$ref": "#/$defs/id"},
            "tags": {"type": "array", "items": {"$ref": "#/$defs/id"}},
            "mode": {"oneOf": [{"const": "a"}, {"const": "b"}]},
            "$ref": {"type": "string"},  # a property *named* $ref is just data
        },
        "required": ["invoice_id"],
    }
    validate_schema_definition(schema)
    assert validate_tool_arguments(schema, {"invoice_id": "inv-1", "tags": ["x"]})


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", "properties": {"a": {"$ref": "#/properties/a"}}},  # cycle
        {"type": "object", "$defs": {"n": {"anyOf": [{"$ref": "#/$defs/n"}]}}},  # cycle
        {"type": "object", "properties": {"a": {"$ref": "#/$defs/missing"}}},
        {"type": "object", "properties": {"a": {"$ref": "#anchor"}}},
        {"type": "object", "$id": "https://attacker.invalid/s"},
        {"type": "object", "properties": {"a": {"$anchor": "x"}}},
        {"type": "object", "properties": {"a": {"$dynamicRef": "#x"}}},
        {"type": "object", "properties": {"a": {"pattern": "a" * 600}}},
        {"type": "object", "properties": {"a": {"anyOf": [{}] * (MAX_COMPOSITION_BRANCHES + 1)}}},
        {"type": "object", "properties": {"a": {"$ref": "https://attacker.invalid/s.json"}}},
    ],
)
def test_unsafe_schemas_are_rejected(schema):
    with pytest.raises(ToolSchemaError):
        validate_schema_definition(schema)


def test_reference_fan_out_is_bounded_by_expanded_size():
    definitions = {
        "leaf": {"type": "object", "properties": {f"p{i}": {"type": "string"} for i in range(40)}}
    }
    schema = {
        "type": "object",
        "$defs": definitions,
        "properties": {f"f{i}": {"$ref": "#/$defs/leaf"} for i in range(100)},
    }
    with pytest.raises(ToolSchemaError, match="too complex"):
        validate_schema_definition(schema)


def test_operational_alert_fields_reach_structured_logs():
    import json
    import logging

    from app.core.logging import JsonFormatter

    record = logging.LogRecord("asg.mcp", logging.CRITICAL, __file__, 1, "alert", None, None)
    record.event = "asg.alert.outcome_write_failed"
    record.correlation_id = "c-1"
    record.execution_state = "succeeded"
    record.arguments = {"secret": "must-not-appear"}
    payload = json.loads(JsonFormatter().format(record))
    assert payload["event"] == "asg.alert.outcome_write_failed"
    assert payload["correlation_id"] == "c-1"
    assert payload["execution_state"] == "succeeded"
    assert "arguments" not in payload
