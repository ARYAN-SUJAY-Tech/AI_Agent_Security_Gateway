"""Declarative resource identity extraction (ADR 0006, WP7.3).

Extraction rules are data in the active tool version's configuration, never
code. Exactly one rule is allowed:

* ``resource_id_pointer``: an RFC 6901 JSON Pointer into the validated
  arguments, e.g. ``"/invoice_id"`` or ``"/target/record_id"``;
* ``resource_id_argument``: a top-level argument name (Milestone 6 shape).

The rule must resolve to exactly one non-empty string. Missing values,
arrays, objects, numbers or anything ambiguous deny. Caller-supplied tenant,
permission, operation, URL or scope values are never read as authorization
metadata.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

MAX_POINTER_LENGTH = 256
MAX_POINTER_DEPTH = 8
_OPERATION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$")


class ResourceResolutionError(ValueError):
    """The gateway cannot derive a canonical resource identity."""


def _authorization(configuration: dict[str, Any]) -> dict[str, Any]:
    authorization = configuration.get("authorization")
    if not isinstance(authorization, dict):
        raise ResourceResolutionError("Tool authorization mapping is missing")
    return authorization


def parse_pointer(pointer: Any) -> list[str]:
    if not isinstance(pointer, str) or not pointer.startswith("/"):
        raise ResourceResolutionError("Resource pointer must be a JSON Pointer")
    if len(pointer) > MAX_POINTER_LENGTH:
        raise ResourceResolutionError("Resource pointer is too long")
    tokens = pointer[1:].split("/")
    if len(tokens) > MAX_POINTER_DEPTH or any(token in {"", "-"} for token in tokens):
        raise ResourceResolutionError("Resource pointer is ambiguous")
    if re.search(r"~(?![01])", pointer):
        raise ResourceResolutionError("Resource pointer has an invalid escape")
    return [token.replace("~1", "/").replace("~0", "~") for token in tokens]


def validate_extraction_rule(authorization: dict[str, Any]) -> None:
    """Static validation used when a version is created (control plane)."""
    operation = authorization.get("operation")
    if not isinstance(operation, str) or not _OPERATION.fullmatch(operation):
        raise ResourceResolutionError("Tool operation mapping is invalid")
    rules = [key for key in ("resource_id_pointer", "resource_id_argument") if key in authorization]
    if len(rules) != 1:
        raise ResourceResolutionError("Exactly one resource extraction rule is required")
    if rules[0] == "resource_id_pointer":
        parse_pointer(authorization["resource_id_pointer"])
    else:
        argument = authorization["resource_id_argument"]
        if not isinstance(argument, str) or not argument or len(argument) > 200:
            raise ResourceResolutionError("Tool resource extraction rule is missing")


def resolve_resource_id(configuration: dict[str, Any], arguments: dict[str, Any]) -> str:
    """Extract a canonical resource ID using an administrator-approved rule."""
    authorization = _authorization(configuration)
    has_pointer = "resource_id_pointer" in authorization
    has_argument = "resource_id_argument" in authorization
    if has_pointer == has_argument:
        raise ResourceResolutionError("Exactly one resource extraction rule is required")
    if has_pointer:
        value: Any = arguments
        for token in parse_pointer(authorization["resource_id_pointer"]):
            if not isinstance(value, dict) or token not in value:
                raise ResourceResolutionError("Tool resource identifier is missing")
            value = value[token]
    else:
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
    operation = _authorization(configuration).get("operation")
    if not isinstance(operation, str) or not operation or len(operation) > 100:
        raise ResourceResolutionError("Tool operation mapping is invalid")
    return operation
