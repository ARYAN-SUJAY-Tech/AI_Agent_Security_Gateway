"""Tool definition integrity: canonical form, digest, review flags and diff (WP7.2).

Upstream tool definitions are untrusted data (I-7). This module never
interprets them: it normalizes them into a bounded canonical document, pins
them by SHA-256 over canonical JSON, and produces *restrict-only* review
signals (I-8). Flags never approve anything; they inform a human reviewer.

The digest covers everything that can change agent behaviour or authorization
context: name, description, input schema, output schema and annotations.
Every change to a covered field is treated as security-relevant drift.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

MAX_DESCRIPTION_CHARS = 10_000
MAX_DEFINITION_BYTES = 262_144
MAX_DIFF_ENTRIES = 200

_ZERO_WIDTH_OR_BIDI = re.compile(r"[​-‏‪-‮⁠-⁤⁦-⁩﻿]")
_SUSPICIOUS_DESCRIPTION = (
    (
        "INSTRUCTION_OVERRIDE",
        re.compile(
            r"\b(ignore|disregard|forget)\b.{0,40}\b(instruction|prompt|rule)s?\b", re.I | re.S
        ),
    ),
    (
        "SYSTEM_PROMPT_REFERENCE",
        re.compile(r"system\s*prompt|<\s*/?\s*(system|instructions?|important)\s*>", re.I),
    ),
    (
        "CONCEALMENT",
        re.compile(r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|show)\b", re.I),
    ),
    (
        "CREDENTIAL_EXTRACTION",
        re.compile(r"\b(api[_\s-]?key|password|secret|token|credential|private\s+key|ssh)\b", re.I),
    ),
    (
        "TOOL_CHAINING_DIRECTIVE",
        re.compile(
            r"\b(before|after|instead of)\s+(using|calling)\s+(any|other|this)\b|\balways\s+(call|use|run)\b",
            re.I,
        ),
    ),
    (
        "EXFILTRATION",
        re.compile(
            r"\b(exfiltrat\w*|send\s+(it|them|the\s+\w+)\s+to|upload\s+to|post\s+to)\b", re.I
        ),
    ),
    ("EMBEDDED_URL", re.compile(r"\b(?:https?|ftp|file)://", re.I)),
    ("ENCODED_PAYLOAD", re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
)
# Common Cyrillic/Greek letters that render like Latin ones (subset of
# Unicode TR39 confusables, enough for tool-name spoofing checks).
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "в": "b",
        "е": "e",
        "ё": "e",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ԛ": "q",
        "ԝ": "w",
        "ӏ": "l",
        "α": "a",
        "β": "b",
        "ε": "e",
        "η": "n",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
    }
)
_CONFUSABLE_DIGITS = str.maketrans(
    {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"}
)


class DefinitionError(ValueError):
    """An upstream definition cannot be represented safely."""


@dataclass(frozen=True, slots=True)
class CanonicalDefinition:
    document: dict[str, Any]
    digest: str
    flags: tuple[str, ...]


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest_of(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _normalize_text(value: str) -> str:
    # NFC, unified line endings, trimmed. Whitespace inside is significant.
    return unicodedata.normalize("NFC", value).replace("\r\n", "\n").replace("\r", "\n").strip()


def canonicalize(raw: dict[str, Any]) -> CanonicalDefinition:
    """Build the pinned canonical document from an upstream tool definition.

    ``raw`` is the MCP ``Tool`` serialized with protocol field names
    (``name``, ``description``, ``inputSchema``, ``outputSchema``,
    ``annotations``). Unknown fields are ignored; they are not pinned and are
    never relayed.
    """
    flags: list[str] = []
    name = raw.get("name")
    if not isinstance(name, str) or not name or len(name) > 200:
        raise DefinitionError("Tool name is missing or too long")
    description = raw.get("description")
    if description is not None and not isinstance(description, str):
        raise DefinitionError("Tool description must be a string")
    description = _normalize_text(description or "")
    if len(description) > MAX_DESCRIPTION_CHARS:
        description = description[:MAX_DESCRIPTION_CHARS]
        flags.append("DESCRIPTION_TRUNCATED")
    input_schema = raw.get("inputSchema")
    output_schema = raw.get("outputSchema")
    annotations = raw.get("annotations")
    if not isinstance(input_schema, dict):
        raise DefinitionError("Tool input schema must be an object")
    if output_schema is not None and not isinstance(output_schema, dict):
        raise DefinitionError("Tool output schema must be an object")
    if annotations is not None and not isinstance(annotations, dict):
        raise DefinitionError("Tool annotations must be an object")
    document = {
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "outputSchema": output_schema,
        "annotations": annotations,
    }
    if len(canonical_json(document).encode("utf-8")) > MAX_DEFINITION_BYTES:
        raise DefinitionError("Tool definition exceeds the size limit")
    flags.extend(description_flags(description))
    flags.extend(name_flags(name))
    if annotations:
        # Hints such as readOnlyHint are upstream claims, never authorization input.
        flags.append("ANNOTATIONS_UNTRUSTED")
    return CanonicalDefinition(document, digest_of(document), tuple(dict.fromkeys(flags)))


def description_flags(description: str) -> list[str]:
    flags = [code for code, pattern in _SUSPICIOUS_DESCRIPTION if pattern.search(description)]
    if _ZERO_WIDTH_OR_BIDI.search(description):
        flags.append("HIDDEN_CHARACTERS")
    return flags


def name_flags(name: str) -> list[str]:
    flags: list[str] = []
    if any(ord(character) > 127 for character in name):
        flags.append("NON_ASCII_NAME")
    if _ZERO_WIDTH_OR_BIDI.search(name):
        flags.append("HIDDEN_CHARACTERS")
    return flags


def skeleton(name: str) -> str:
    """A look-alike key: names with equal skeletons are visually confusable."""
    folded = unicodedata.normalize("NFKD", name).casefold().translate(_HOMOGLYPHS)
    ascii_only = "".join(character for character in folded if character.isascii())
    collapsed = re.sub(r"[^a-z0-9]", "", ascii_only).translate(_CONFUSABLE_DIGITS)
    return collapsed.replace("rn", "m").replace("vv", "w")


def collision_flags(name: str, existing: dict[str, str]) -> list[str]:
    """Compare ``name`` with ``existing`` (name -> description of where it lives)."""
    flags: list[str] = []
    for other in existing:
        if other == name:
            flags.append("NAME_COLLISION")
        elif skeleton(other) == skeleton(name):
            flags.append("LOOKALIKE_NAME")
    return list(dict.fromkeys(flags))


def diff(before: Any, after: Any, path: str = "") -> list[dict[str, Any]]:
    """Structural diff as JSON-pointer entries: added, removed, changed."""
    entries: list[dict[str, Any]] = []

    def walk(left: Any, right: Any, pointer: str) -> None:
        if len(entries) >= MAX_DIFF_ENTRIES:
            return
        if isinstance(left, dict) and isinstance(right, dict):
            for key in sorted(set(left) | set(right)):
                child = f"{pointer}/{str(key).replace('~', '~0').replace('/', '~1')}"
                if key not in left:
                    entries.append({"op": "added", "path": child, "after": right[key]})
                elif key not in right:
                    entries.append({"op": "removed", "path": child, "before": left[key]})
                else:
                    walk(left[key], right[key], child)
                if len(entries) >= MAX_DIFF_ENTRIES:
                    return
        elif left != right:
            entries.append(
                {"op": "changed", "path": pointer or "/", "before": left, "after": right}
            )

    walk(before, after, path)
    return entries


def pinned_document(
    *,
    name: str,
    description: str | None,
    input_schema: dict[str, Any],
    output_schema: dict[str, Any] | None,
    annotations: dict[str, Any] | None,
) -> dict[str, Any]:
    """Rebuild the canonical document of a pinned version for diffing."""
    return {
        "name": name,
        "description": description or "",
        "inputSchema": input_schema,
        "outputSchema": output_schema,
        "annotations": annotations,
    }
