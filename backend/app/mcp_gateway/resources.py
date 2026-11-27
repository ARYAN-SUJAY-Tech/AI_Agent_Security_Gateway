from __future__ import annotations

import unicodedata
from typing import Any


class ResourceResolutionError(ValueError):
    """The gateway cannot derive a canonical resource identity."""


def resolve_resource_id(configuration: dict[str, Any], arguments: dict[str, Any]) -> str:
    """Extract a canonical resource ID using an administrator-approved rule.

    Configuration shape:
      {"authorization": {"operation": "read", "resource_id_argument": "invoice_id"}}

    Caller-supplied tenant, permission, operation, URL, or resource-scope values
    are never read as authorization metadata.
    """
    authorization = configuration.get("authorization")
    if not isinstance(authorization, dict):
        raise ResourceResolutionError("Tool authorization mapping is missing")
    argument_name = authorization.get("resource_id_argument")
    if not isinstance(argument_name, str) or not argument_name:
        raise ResourceResolutionError("Tool resource extraction rule is missing")
    value = arguments.get(argument_name)
    if not isinstance(value, str):
        raise ResourceResolutionError("Tool resource identifier is missing or invalid")
    canonical = unicodedata.normalize("NFC", value).strip()
    if not canonical or len(canonical) > 512:
        raise ResourceResolutionError("Tool resource identifier is invalid")
    if any(ord(character) < 32 or ord(character) == 127 for character in canonical):
        raise ResourceResolutionError("Tool resource identifier contains control characters")
    return canonical


def resolve_operation(configuration: dict[str, Any]) -> str:
    authorization = configuration.get("authorization")
    if not isinstance(authorization, dict):
        raise ResourceResolutionError("Tool authorization mapping is missing")
    operation = authorization.get("operation")
    if not isinstance(operation, str) or not operation or len(operation) > 100:
        raise ResourceResolutionError("Tool operation mapping is invalid")
    return operation
