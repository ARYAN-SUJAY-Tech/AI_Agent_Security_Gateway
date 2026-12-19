"""Administrator team management (production usability).

Invite administrators, change their role or disable them, in the
administrator's own organization only. Anti-escalation rules:

* only ``owner`` may grant, change or remove ``owner``/``admin`` memberships;
* ``admin`` may manage ``operator`` and ``auditor`` memberships only;
* the last active ``owner`` can never be demoted or disabled (no lock-out);
* identities are bound to the configured OIDC issuer: an invite names the
  exact ``sub`` claim the identity provider will present;
* with built-in sign-in the subject is an email address, and a *new* account
  gets a temporary password, returned once. An account that already exists in
  another organization is refused: whoever created it may know its password,
  so only the server operator can link it (``app.cli.local_admin add-member``).

Disabling a membership takes effect on the next request (memberships are
checked on every request). Every change is audited with a reason.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import local
from app.auth.admin import require_admin_roles
from app.auth.principals import AdminPrincipal
from app.core.config import Settings, get_settings
from app.database.models import AdminMembership, AdminUser
from app.database.session import get_db_session
from app.governance.common import GovernanceError, add_governance_event, not_found
from app.schemas.governance import Reason

router = APIRouter(prefix="/api/v1/memberships", tags=["memberships"])

Role = Literal["owner", "admin", "operator", "auditor"]
PRIVILEGED = frozenset({"owner", "admin"})


class MembershipInvite(Reason):
    subject: str = Field(min_length=1, max_length=200)
    role: Role
    email: str | None = Field(default=None, max_length=320)
    display_name: str | None = Field(default=None, max_length=200)

    @field_validator("subject")
    @classmethod
    def _subject(cls, value: str) -> str:
        if value != value.strip() or any(ord(character) < 32 for character in value):
            raise ValueError("subject must be the exact OIDC 'sub' claim")
        return value


class MembershipUpdate(Reason):
    role: Role | None = None
    status: Literal["active", "disabled"] | None = None


class MembershipRead(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: uuid.UUID
    admin_user_id: uuid.UUID
    role: str
    status: str
    subject: str
    email: str | None
    display_name: str | None


def _read(membership: AdminMembership, user: AdminUser) -> dict[str, Any]:
    return MembershipRead(
        id=membership.id,
        admin_user_id=user.id,
        role=membership.role,
        status=membership.status,
        subject=user.external_subject.split("|", 1)[-1],
        email=user.email,
        display_name=user.display_name,
    ).model_dump(mode="json")


def _may_manage(actor: AdminPrincipal, *roles: str) -> None:
    if actor.role == "owner":
        return
    if actor.role == "admin" and not (set(roles) & PRIVILEGED):
        return
    raise GovernanceError(403, "INSUFFICIENT_ADMIN_ROLE")


async def _active_owners(session: AsyncSession, organization_id: uuid.UUID) -> int:
    count = await session.scalar(
        select(func.count())
        .select_from(AdminMembership)
        .where(
            AdminMembership.organization_id == organization_id,
            AdminMembership.role == "owner",
            AdminMembership.status == "active",
        )
    )
    return int(count or 0)


@router.get("")
async def list_memberships(
    principal: AdminPrincipal = Depends(require_admin_roles("owner", "admin", "auditor")),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rows = await session.execute(
        select(AdminMembership, AdminUser)
        .join(AdminUser, AdminUser.id == AdminMembership.admin_user_id)
        .where(AdminMembership.organization_id == principal.organization_id)
        .order_by(AdminMembership.created_at)
        .limit(500)
    )
    return {"data": {"items": [_read(m, u) for m, u in rows.all()], "next_cursor": None}}


@router.post("", status_code=status.HTTP_201_CREATED)
async def invite_membership(
    payload: MembershipInvite,
    request: Request,
    response: Response,
    principal: AdminPrincipal = Depends(require_admin_roles("owner", "admin")),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    _may_manage(principal, payload.role)
    local_login = settings.admin_login == "local"
    subject, email = payload.subject, payload.email
    if local_login:
        try:
            subject = email = local.normalize_email(payload.subject)
        except ValueError:
            raise GovernanceError(422, "INVALID_EMAIL") from None
        external_subject = local.external_subject(subject)
    elif not settings.admin_oidc_issuer:
        raise GovernanceError(503, "ADMIN_IDENTITY_PROVIDER_NOT_CONFIGURED")
    else:
        external_subject = f"{settings.admin_oidc_issuer}|{subject}"
    if len(external_subject) > 255:
        raise GovernanceError(422, "SUBJECT_TOO_LONG")
    user = await session.scalar(
        select(AdminUser).where(AdminUser.external_subject == external_subject)
    )
    temporary_password: str | None = None
    is_new = user is None
    if user is None:
        user = AdminUser(
            id=uuid.uuid4(),
            external_subject=external_subject,
            email=email,
            display_name=payload.display_name,
            status="active",
        )
        session.add(user)
        await session.flush()
        if local_login:
            temporary_password = await local.set_temporary_password(session, user.id)
    existing = await session.scalar(
        select(AdminMembership.id).where(
            AdminMembership.organization_id == principal.organization_id,
            AdminMembership.admin_user_id == user.id,
        )
    )
    if existing is not None:
        raise GovernanceError(409, "MEMBERSHIP_EXISTS")
    if local_login and not is_new:
        raise GovernanceError(409, "LOCAL_ACCOUNT_EXISTS")
    membership = AdminMembership(
        id=uuid.uuid4(),
        organization_id=principal.organization_id,
        admin_user_id=user.id,
        role=payload.role,
        status="active",
    )
    session.add(membership)
    await session.flush()
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="membership.created",
        reason=payload.reason,
        resource_kind="membership",
        resource_id=membership.id,
        after={"role": membership.role, "status": membership.status},
        extra={"subject": subject},
    )
    await session.commit()
    data = _read(membership, user)
    if temporary_password is not None:
        response.headers["Cache-Control"] = "no-store"
        data["temporary_password"] = temporary_password
    return {"data": data}


@router.patch("/{membership_id}")
async def update_membership(
    membership_id: uuid.UUID,
    payload: MembershipUpdate,
    request: Request,
    principal: AdminPrincipal = Depends(require_admin_roles("owner", "admin")),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    row = (
        await session.execute(
            select(AdminMembership, AdminUser)
            .join(AdminUser, AdminUser.id == AdminMembership.admin_user_id)
            .where(
                AdminMembership.id == membership_id,
                AdminMembership.organization_id == principal.organization_id,
            )
            .with_for_update(of=AdminMembership)
        )
    ).one_or_none()
    if row is None:
        raise not_found("MEMBERSHIP_NOT_FOUND")
    membership, user = row
    if payload.role is None and payload.status is None:
        raise GovernanceError(422, "EMPTY_UPDATE")
    new_role = payload.role or membership.role
    new_status = payload.status or membership.status
    _may_manage(principal, membership.role, new_role)
    was_active_owner = membership.role == "owner" and membership.status == "active"
    stays_active_owner = new_role == "owner" and new_status == "active"
    if was_active_owner and not stays_active_owner:
        # Serialize owner changes so two concurrent demotions cannot both pass.
        await session.execute(
            select(AdminMembership.id)
            .where(
                AdminMembership.organization_id == principal.organization_id,
                AdminMembership.role == "owner",
            )
            .with_for_update()
        )
        if await _active_owners(session, principal.organization_id) <= 1:
            raise GovernanceError(409, "LAST_OWNER")
    before = {"role": membership.role, "status": membership.status}
    membership.role = new_role
    membership.status = new_status
    add_governance_event(
        session,
        request=request,
        principal=principal,
        organization_id=principal.organization_id,
        event_type="membership.updated",
        reason=payload.reason,
        resource_kind="membership",
        resource_id=membership.id,
        before=before,
        after={"role": membership.role, "status": membership.status},
    )
    await session.commit()
    return {"data": _read(membership, user)}
