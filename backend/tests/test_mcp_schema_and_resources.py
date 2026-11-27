import pytest

from app.mcp_gateway.resources import (
    ResourceResolutionError,
    resolve_operation,
    resolve_resource_id,
)
from app.mcp_gateway.schemas import ToolSchemaError, validate_tool_arguments


def test_schema_accepts_valid_arguments_and_rejects_extra_fields():
    schema = {
        "type": "object",
        "properties": {"invoice_id": {"type": "string", "minLength": 1}},
        "required": ["invoice_id"],
        "additionalProperties": False,
    }
    assert validate_tool_arguments(schema, {"invoice_id": "inv-123"}) == {"invoice_id": "inv-123"}
    with pytest.raises(ToolSchemaError):
        validate_tool_arguments(schema, {"invoice_id": "inv-123", "permission": "admin"})


def test_schema_rejects_remote_references():
    schema = {
        "type": "object",
        "properties": {"payload": {"$ref": "https://attacker.invalid/schema.json"}},
    }
    with pytest.raises(ToolSchemaError, match="local JSON Schema references"):
        validate_tool_arguments(schema, {"payload": {}})


def test_schema_rejects_non_object_arguments():
    with pytest.raises(ToolSchemaError, match="JSON object"):
        validate_tool_arguments({"type": "object"}, ["not", "an", "object"])


def test_resource_identity_comes_from_approved_argument_mapping():
    configuration = {
        "authorization": {
            "operation": "invoice.read",
            "resource_id_argument": "invoice_id",
        }
    }
    assert resolve_operation(configuration) == "invoice.read"
    assert resolve_resource_id(configuration, {"invoice_id": "  inv-123  "}) == "inv-123"


def test_resource_identity_does_not_accept_caller_scope_or_tenant_fields():
    configuration = {
        "authorization": {
            "operation": "invoice.read",
            "resource_id_argument": "invoice_id",
        }
    }
    with pytest.raises(ResourceResolutionError):
        resolve_resource_id(
            configuration,
            {"organization_id": "another-tenant", "resource_scope": "*"},
        )


def test_resource_identity_rejects_control_characters():
    configuration = {
        "authorization": {
            "operation": "invoice.read",
            "resource_id_argument": "invoice_id",
        }
    }
    with pytest.raises(ResourceResolutionError):
        resolve_resource_id(configuration, {"invoice_id": "inv-1\nadmin"})


@pytest.mark.asyncio
async def test_upstream_endpoint_requires_explicit_destination_allowlist():
    from app.core.config import Settings
    from app.mcp_gateway.upstream import DestinationPolicy, UpstreamEndpointError

    settings = Settings(app_env="test", upstream_allowed_destinations=[])
    with pytest.raises(UpstreamEndpointError, match="not allowlisted"):
        await DestinationPolicy(settings).prepare("https://upstream.example.test/mcp")
