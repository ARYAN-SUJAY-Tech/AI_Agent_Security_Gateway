"""Pure deterministic authorization evaluation.

This module deliberately has no FastAPI, MCP, or database dependency. Database
records are converted to immutable inputs by the service layer before calling
this evaluator.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

Effect = Literal["allow", "deny"]


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    organization_id: uuid.UUID
    agent_id: uuid.UUID
    permission_code: str
    resource_type: str
    resource_id: str | None = None
    resource_namespace: str | None = None


@dataclass(frozen=True, slots=True)
class PermissionEffect:
    effect: Effect


@dataclass(frozen=True, slots=True)
class ScopedGrant:
    effect: Effect
    resource_type: str
    resource_scope: dict[str, object]
    expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class PolicyRule:
    policy_id: uuid.UUID
    version_number: int
    effect: Effect
    definition: dict[str, object]
    priority: int = 100


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    allowed: bool
    reason_code: str
    permission_code: str
    resource_type: str
    policy_id: uuid.UUID | None = None
    policy_version: int | None = None


@dataclass(frozen=True, slots=True)
class AuthorizationResult:
    decision: AuthorizationDecision
    evaluated_at: datetime


def _normalize_namespace(value: str) -> str | None:
    """Normalize a slash-delimited namespace without resolving ambiguous paths."""
    if not value or "\\" in value or "*" in value:
        return None
    segments = value.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        return None
    if any(any(ord(character) < 32 for character in segment) for segment in segments):
        return None
    return "/".join(segments)


def normalize_namespace(value: str) -> str | None:
    """Public alias used by the control plane to validate grant namespaces."""
    return _normalize_namespace(value)


def _scope_matches(scope: dict[str, object], request: AuthorizationRequest) -> bool | None:
    mode = scope.get("mode")
    if mode == "allowlist":
        resource_ids = scope.get("resource_ids")
        if (
            not isinstance(resource_ids, list)
            or request.resource_id is None
            or not all(isinstance(item, str) for item in resource_ids)
        ):
            return None
        return request.resource_id in resource_ids

    if mode == "namespace":
        namespace = scope.get("namespace")
        if not isinstance(namespace, str) or request.resource_namespace is None:
            return None
        grant_namespace = _normalize_namespace(namespace)
        resource_namespace = _normalize_namespace(request.resource_namespace)
        if grant_namespace is None or resource_namespace is None:
            return None
        # Segment-aware ancestry avoids unsafe raw string-prefix matches.
        return resource_namespace == grant_namespace or resource_namespace.startswith(
            f"{grant_namespace}/"
        )

    return None


def _policy_matches(policy: PolicyRule, request: AuthorizationRequest) -> bool:
    """Evaluate the intentionally small, deterministic Phase 1 policy DSL."""
    definition = policy.definition
    if set(definition) != {"match"}:
        raise ValueError("unsupported policy definition shape")
    match = definition.get("match")
    if not isinstance(match, dict) or not match:
        raise ValueError("policy match must be a non-empty object")

    allowed_keys = {
        "permission_code",
        "resource_type",
        "resource_id",
        "resource_namespace",
    }
    if not set(match).issubset(allowed_keys):
        raise ValueError("unsupported policy match attribute")

    actual_values: dict[str, str | None] = {
        "permission_code": request.permission_code,
        "resource_type": request.resource_type,
        "resource_id": request.resource_id,
        "resource_namespace": request.resource_namespace,
    }
    for key, expected in match.items():
        if not isinstance(expected, str) or not expected:
            raise ValueError("policy match values must be non-empty strings")
        if actual_values[key] != expected:
            return False
    return True


def evaluate_authorization(
    request: AuthorizationRequest,
    *,
    role_effects: list[PermissionEffect],
    scoped_grants: list[ScopedGrant],
    policies: list[PolicyRule],
    evaluated_at: datetime,
) -> AuthorizationResult:
    """Apply tenant, expiry, resource scope, policy, and deny-overrides rules."""

    def result(
        allowed: bool,
        reason: str,
        policy: PolicyRule | None = None,
    ) -> AuthorizationResult:
        return AuthorizationResult(
            AuthorizationDecision(
                allowed=allowed,
                reason_code=reason,
                permission_code=request.permission_code,
                resource_type=request.resource_type,
                policy_id=policy.policy_id if policy else None,
                policy_version=policy.version_number if policy else None,
            ),
            evaluated_at,
        )

    if not request.permission_code or not request.resource_type:
        return result(False, "INVALID_AUTHORIZATION_REQUEST")
    if request.resource_id is None and request.resource_namespace is None:
        return result(False, "RESOURCE_IDENTITY_REQUIRED")
    if request.resource_id is not None and not request.resource_id.strip():
        return result(False, "INVALID_RESOURCE_IDENTITY")
    if (
        request.resource_namespace is not None
        and _normalize_namespace(request.resource_namespace) is None
    ):
        return result(False, "INVALID_RESOURCE_NAMESPACE")

    # Any active role deny is decisive, independent of allow grants.
    if any(item.effect == "deny" for item in role_effects):
        return result(False, "EXPLICIT_DENY")

    active_grants = [
        grant
        for grant in scoped_grants
        if grant.expires_at is None or grant.expires_at > evaluated_at
    ]
    matching_grants: list[ScopedGrant] = []
    for grant in active_grants:
        if grant.resource_type != request.resource_type:
            continue
        scope_match = _scope_matches(grant.resource_scope, request)
        if grant.effect == "deny" and scope_match is None:
            return result(False, "SCOPE_EVALUATION_ERROR")
        if scope_match is True:
            matching_grants.append(grant)

    if any(grant.effect == "deny" for grant in matching_grants):
        return result(False, "EXPLICIT_DENY")

    has_scoped_allow = any(grant.effect == "allow" for grant in matching_grants)
    if not has_scoped_allow:
        return result(False, "RESOURCE_SCOPE_MISMATCH" if active_grants else "NO_MATCHING_ALLOW")

    # A matching direct scoped allow is an explicit permission grant. Role
    # allows can organize action entitlements but never bypass this scope.

    try:
        for policy in sorted(policies, key=lambda item: (item.priority, str(item.policy_id))):
            if _policy_matches(policy, request) and policy.effect == "deny":
                return result(False, "POLICY_DENY", policy)
    except (TypeError, ValueError):
        return result(False, "POLICY_EVALUATION_ERROR")

    return result(True, "AUTHORIZED")
