"""Approved JSON Schema handling with resource bounds (WP6.5).

Schemas come from administrator-approved records but originate from
untrusted upstream definitions, so they are treated as hostile input:

* only local JSON-pointer references (``#`` or ``#/...``) are allowed and
  nothing is ever fetched;
* keywords that change resolution scope (``$id``, ``$anchor``,
  ``$dynamicRef``, ...) are rejected so the static analysis below matches
  what the validator does;
* reference cycles are rejected and the *expanded* size of the schema (each
  ``$ref`` counted as its target) is bounded, which bounds the work of
  composition keywords (``anyOf``/``oneOf``/``allOf``/``not``/conditionals);
* composition arrays and regular-expression patterns are bounded.

Compiled validators are cached by canonical schema text, and argument
validation runs in a worker thread so the event loop is never blocked.
"""

from __future__ import annotations

import asyncio
import json
from functools import lru_cache
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

MAX_SCHEMA_BYTES = 65_536
MAX_SCHEMA_DEPTH = 16
MAX_ARGUMENT_BYTES = 262_144
MAX_ARGUMENT_DEPTH = 24
MAX_EXPANDED_SCHEMA_NODES = 2_000
MAX_COMPOSITION_BRANCHES = 32
MAX_REFERENCES = 128
MAX_PATTERN_LENGTH = 512

_SCOPE_KEYWORDS = frozenset(
    {"$id", "$anchor", "$dynamicAnchor", "$dynamicRef", "$recursiveRef", "$recursiveAnchor"}
)
_COMPOSITION_KEYWORDS = frozenset({"anyOf", "oneOf", "allOf", "prefixItems"})
_PATTERN_KEYWORDS = frozenset({"pattern"})


class ToolSchemaError(ValueError):
    """An approved schema or invocation argument object is invalid."""


def _check_depth(value: Any, *, maximum: int, depth: int = 0) -> None:
    if depth > maximum:
        raise ToolSchemaError("JSON nesting limit exceeded")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ToolSchemaError("JSON object keys must be strings")
            _check_depth(item, maximum=maximum, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, maximum=maximum, depth=depth + 1)


def _resolve_pointer(root: Any, reference: str) -> Any:
    if reference == "#":
        return root
    if not reference.startswith("#/"):
        raise ToolSchemaError("Only local JSON Schema references (JSON pointers) are supported")
    node = root
    for raw_token in reference[2:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            raise ToolSchemaError("Schema reference does not resolve within the document")
    return node


class _ComplexityBudget:
    def __init__(self, root: Any) -> None:
        self.root = root
        self.references = 0
        self.memo: dict[str, int] = {}

    def cost(self, node: Any, active_refs: tuple[str, ...] = ()) -> int:
        if isinstance(node, list):
            return 1 + sum(self.cost(item, active_refs) for item in node)
        if not isinstance(node, dict):
            return 1
        total = 1
        for key, value in node.items():
            if key in _SCOPE_KEYWORDS:
                raise ToolSchemaError(f"Schema keyword {key} is not supported")
            if key in _COMPOSITION_KEYWORDS and isinstance(value, list):
                if len(value) > MAX_COMPOSITION_BRANCHES:
                    raise ToolSchemaError("Schema composition has too many branches")
            if key in _PATTERN_KEYWORDS and isinstance(value, str):
                if len(value) > MAX_PATTERN_LENGTH:
                    raise ToolSchemaError("Schema pattern is too long")
            if key == "patternProperties" and isinstance(value, dict):
                if any(len(pattern) > MAX_PATTERN_LENGTH for pattern in value):
                    raise ToolSchemaError("Schema pattern is too long")
            if key == "$ref":
                if not isinstance(value, str):
                    raise ToolSchemaError("Schema references must be strings")
                total += self._reference_cost(value, active_refs)
            elif key in {"properties", "patternProperties", "$defs", "definitions"} and isinstance(
                value, dict
            ):
                # Property *names* are data, not keywords; only values are schemas.
                total += sum(self.cost(item, active_refs) for item in value.values())
            elif key in {"enum", "const", "default", "examples"}:
                total += 1
            else:
                total += self.cost(value, active_refs)
            if total > MAX_EXPANDED_SCHEMA_NODES:
                raise ToolSchemaError("Schema is too complex after reference expansion")
        return total

    def _reference_cost(self, reference: str, active_refs: tuple[str, ...]) -> int:
        self.references += 1
        if self.references > MAX_REFERENCES:
            raise ToolSchemaError("Schema has too many references")
        if reference in active_refs:
            raise ToolSchemaError("Recursive schema references are not supported")
        if reference not in self.memo:
            target = _resolve_pointer(self.root, reference)
            self.memo[reference] = self.cost(target, (*active_refs, reference))
        return self.memo[reference]


def _canonical(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, sort_keys=True)


@lru_cache(maxsize=512)
def _compiled(canonical_schema: str) -> Draft202012Validator:
    schema = json.loads(canonical_schema)
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ToolSchemaError("Approved tool schema is invalid") from exc
    return Draft202012Validator(schema)


def validate_schema_definition(schema: Any) -> Draft202012Validator:
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise ToolSchemaError("Tool input schema must be a JSON object schema")
    canonical = _canonical(schema)
    if len(canonical.encode("utf-8")) > MAX_SCHEMA_BYTES:
        raise ToolSchemaError("Tool schema exceeds the configured size limit")
    _check_depth(schema, maximum=MAX_SCHEMA_DEPTH)
    _ComplexityBudget(schema).cost(schema)
    return _compiled(canonical)


def validate_tool_arguments(schema: Any, arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise ToolSchemaError("Tool arguments must be a JSON object")
    encoded = json.dumps(arguments, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_ARGUMENT_BYTES:
        raise ToolSchemaError("Tool arguments exceed the configured size limit")
    _check_depth(arguments, maximum=MAX_ARGUMENT_DEPTH)
    validator = validate_schema_definition(schema)
    try:
        validator.validate(arguments)
    except ValidationError as exc:
        raise ToolSchemaError("Tool arguments do not match the approved schema") from exc
    return arguments


async def validate_tool_arguments_async(schema: Any, arguments: Any) -> dict[str, Any]:
    """Validate off the event loop; CPU-heavy schemas must not stall other requests."""
    return await asyncio.to_thread(validate_tool_arguments, schema, arguments)


async def validate_structured_output_async(schema: Any, value: Any) -> None:
    def _validate() -> None:
        validator = validate_schema_definition(schema)
        try:
            validator.validate(value)
        except ValidationError as exc:
            raise ToolSchemaError("Tool output does not match the approved schema") from exc

    await asyncio.to_thread(_validate)
