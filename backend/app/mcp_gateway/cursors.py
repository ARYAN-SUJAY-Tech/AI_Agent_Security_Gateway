"""Opaque, tenant- and agent-bound pagination cursors for ``tools/list``.

A cursor is ``base64url(json) + "." + base64url(HMAC-SHA256)``. It binds the
organization and agent it was issued to, so it cannot be replayed by another
tenant or agent, and it carries only the last returned public tool name.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import uuid

from pydantic import SecretStr

_MAX_CURSOR_LENGTH = 1_024


class InvalidCursorError(ValueError):
    """The cursor is malformed, tampered with, or bound to another principal."""


class CursorCodec:
    def __init__(self, secret: SecretStr | None) -> None:
        # Without a configured secret, cursors are valid only within this process.
        key = secret.get_secret_value() if secret is not None else secrets.token_hex(32)
        self._key = hashlib.sha256(b"asg-mcp-cursor-v1\x00" + key.encode("utf-8")).digest()

    def _sign(self, payload: bytes) -> bytes:
        return hmac.new(self._key, payload, hashlib.sha256).digest()

    def encode(self, *, organization_id: uuid.UUID, agent_id: uuid.UUID, after: str) -> str:
        payload = json.dumps(
            {"v": 1, "o": str(organization_id), "a": str(agent_id), "k": after},
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return f"{_b64(payload)}.{_b64(self._sign(payload))}"

    def decode(self, cursor: str, *, organization_id: uuid.UUID, agent_id: uuid.UUID) -> str:
        if not cursor or len(cursor) > _MAX_CURSOR_LENGTH or cursor.count(".") != 1:
            raise InvalidCursorError("Invalid cursor")
        encoded_payload, encoded_signature = cursor.split(".")
        try:
            payload = _unb64(encoded_payload)
            signature = _unb64(encoded_signature)
        except ValueError as exc:
            raise InvalidCursorError("Invalid cursor") from exc
        if not hmac.compare_digest(signature, self._sign(payload)):
            raise InvalidCursorError("Invalid cursor")
        try:
            data = json.loads(payload)
        except ValueError as exc:  # pragma: no cover - signed payloads are ours
            raise InvalidCursorError("Invalid cursor") from exc
        if (
            not isinstance(data, dict)
            or data.get("v") != 1
            or data.get("o") != str(organization_id)
            or data.get("a") != str(agent_id)
            or not isinstance(data.get("k"), str)
        ):
            raise InvalidCursorError("Invalid cursor")
        return str(data["k"])


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid base64") from exc
