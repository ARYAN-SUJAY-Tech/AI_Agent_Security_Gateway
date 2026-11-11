from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.authorization.engine import (
    AuthorizationRequest,
    PermissionEffect,
    PolicyRule,
    ScopedGrant,
    evaluate_authorization,
)

NOW = datetime(2026, 11, 11, 12, 0, tzinfo=UTC)
ORG_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")
AGENT_ID = uuid.UUID("00000000-0000-0000-0000-000000000002")


def request(**overrides: object) -> AuthorizationRequest:
    values: dict[str, object] = {
        "organization_id": ORG_ID,
        "agent_id": AGENT_ID,
        "permission_code": "records.read",
        "resource_type": "record",
        "resource_id": "record-123",
        "resource_namespace": None,
    }
    values.update(overrides)
    return AuthorizationRequest(**values)  # type: ignore[arg-type]


def grant(
    *,
    effect: str = "allow",
    scope: dict[str, object] | None = None,
    expires_at: datetime | None = None,
    resource_type: str = "record",
) -> ScopedGrant:
    return ScopedGrant(
        effect=effect,  # type: ignore[arg-type]
        resource_type=resource_type,
        resource_scope=scope or {"mode": "allowlist", "resource_ids": ["record-123"]},
        expires_at=expires_at,
    )


def evaluate(
    authorization_request: AuthorizationRequest | None = None,
    *,
    role_effects: list[PermissionEffect] | None = None,
    grants: list[ScopedGrant] | None = None,
    policies: list[PolicyRule] | None = None,
):
    return evaluate_authorization(
        authorization_request or request(),
        role_effects=role_effects or [],
        scoped_grants=grants or [],
        policies=policies or [],
        evaluated_at=NOW,
    ).decision


def test_scoped_direct_allow_authorizes_exact_resource() -> None:
    decision = evaluate(grants=[grant()])
    assert decision.allowed is True
    assert decision.reason_code == "AUTHORIZED"


def test_missing_grant_defaults_to_deny() -> None:
    decision = evaluate()
    assert decision.allowed is False
    assert decision.reason_code == "NO_MATCHING_ALLOW"


def test_role_allow_without_resource_scope_does_not_authorize() -> None:
    decision = evaluate(role_effects=[PermissionEffect("allow")])
    assert decision.allowed is False
    assert decision.reason_code == "NO_MATCHING_ALLOW"


def test_role_deny_overrides_scoped_allow() -> None:
    decision = evaluate(
        role_effects=[PermissionEffect("allow"), PermissionEffect("deny")],
        grants=[grant()],
    )
    assert decision.allowed is False
    assert decision.reason_code == "EXPLICIT_DENY"


def test_direct_deny_overrides_direct_allow() -> None:
    decision = evaluate(grants=[grant(), grant(effect="deny")])
    assert decision.allowed is False
    assert decision.reason_code == "EXPLICIT_DENY"


def test_allowlist_rejects_other_resource() -> None:
    decision = evaluate(
        request(resource_id="record-999"),
        grants=[grant()],
    )
    assert decision.allowed is False
    assert decision.reason_code == "RESOURCE_SCOPE_MISMATCH"


def test_expired_grant_is_ignored() -> None:
    decision = evaluate(
        grants=[grant(expires_at=NOW - timedelta(seconds=1))],
    )
    assert decision.allowed is False
    assert decision.reason_code == "NO_MATCHING_ALLOW"


def test_namespace_scope_matches_segment_boundary() -> None:
    decision = evaluate(
        request(resource_id=None, resource_namespace="org/acme/project-a/documents"),
        grants=[grant(scope={"mode": "namespace", "namespace": "org/acme/project-a"})],
    )
    assert decision.allowed is True


def test_namespace_scope_does_not_match_raw_string_prefix() -> None:
    decision = evaluate(
        request(resource_id=None, resource_namespace="org/acme/project-alpha"),
        grants=[grant(scope={"mode": "namespace", "namespace": "org/acme/project-a"})],
    )
    assert decision.allowed is False
    assert decision.reason_code == "RESOURCE_SCOPE_MISMATCH"


@pytest.mark.parametrize(
    "namespace", ["", "/root", "root/", "root//child", "root/../secret", "root/*"]
)
def test_invalid_resource_namespace_fails_closed(namespace: str) -> None:
    decision = evaluate(request(resource_id=None, resource_namespace=namespace), grants=[grant()])
    assert decision.allowed is False
    assert decision.reason_code == "INVALID_RESOURCE_NAMESPACE"


def test_matching_deny_policy_overrides_scoped_allow() -> None:
    policy = PolicyRule(
        policy_id=uuid.uuid4(),
        version_number=2,
        effect="deny",
        definition={"match": {"permission_code": "records.read", "resource_id": "record-123"}},
    )
    decision = evaluate(grants=[grant()], policies=[policy])
    assert decision.allowed is False
    assert decision.reason_code == "POLICY_DENY"
    assert decision.policy_id == policy.policy_id
    assert decision.policy_version == 2


def test_non_matching_deny_policy_does_not_block() -> None:
    policy = PolicyRule(
        policy_id=uuid.uuid4(),
        version_number=1,
        effect="deny",
        definition={"match": {"resource_id": "another-record"}},
    )
    decision = evaluate(grants=[grant()], policies=[policy])
    assert decision.allowed is True


def test_malformed_active_policy_fails_closed() -> None:
    policy = PolicyRule(
        policy_id=uuid.uuid4(),
        version_number=1,
        effect="deny",
        definition={"match": {"unknown_attribute": "value"}},
    )
    decision = evaluate(grants=[grant()], policies=[policy])
    assert decision.allowed is False
    assert decision.reason_code == "POLICY_EVALUATION_ERROR"


def test_policy_allow_does_not_create_permission() -> None:
    policy = PolicyRule(
        policy_id=uuid.uuid4(),
        version_number=1,
        effect="allow",
        definition={"match": {"permission_code": "records.read"}},
    )
    decision = evaluate(policies=[policy])
    assert decision.allowed is False
    assert decision.reason_code == "NO_MATCHING_ALLOW"


def test_resource_type_mismatch_denies() -> None:
    decision = evaluate(grants=[grant(resource_type="invoice")])
    assert decision.allowed is False
    assert decision.reason_code == "RESOURCE_SCOPE_MISMATCH"


def test_ambiguous_deny_scope_fails_closed_even_with_matching_allow() -> None:
    decision = evaluate(
        request(resource_id="record-123", resource_namespace=None),
        grants=[
            grant(),
            grant(
                effect="deny",
                scope={"mode": "namespace", "namespace": "org/acme"},
            ),
        ],
    )
    assert decision.allowed is False
    assert decision.reason_code == "SCOPE_EVALUATION_ERROR"
