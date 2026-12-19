"""Manage built-in administrator accounts (``ADMIN_LOGIN=local``, ADR 0013).

Run on the server, for example with Docker Compose::

    docker compose exec api python -m app.cli.local_admin create-owner \\
        --organization "Acme" --email you@acme.example
    docker compose exec api python -m app.cli.local_admin reset-password \\
        --email you@acme.example
    docker compose exec api python -m app.cli.local_admin add-member \\
        --organization-slug acme --email you@acme.example --role admin

Passwords are generated, printed once and must be changed at first sign-in.
"""

from __future__ import annotations

import argparse
import asyncio
import re
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import local
from app.core.config import get_settings
from app.database.models import AdminMembership, AdminUser, AuditEvent, Organization
from app.database.session import create_database_resources

ROLES = ("owner", "admin", "operator", "auditor")


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:100].strip("-")
    if not slug:
        raise SystemExit("Pass --slug: the organization name has no letters a-z or digits.")
    return slug


def _event(organization_id: uuid.UUID, event_type: str, **metadata: str) -> AuditEvent:
    return AuditEvent(
        organization_id=organization_id,
        actor_type="system",
        event_type=event_type,
        outcome="success",
        correlation_id=uuid.uuid4(),
        metadata_json={"source": "cli", **metadata},
    )


async def _user(session: AsyncSession, email: str) -> AdminUser | None:
    found: AdminUser | None = await session.scalar(
        select(AdminUser).where(AdminUser.external_subject == local.external_subject(email))
    )
    return found


async def _ensure_user(session: AsyncSession, email: str) -> tuple[AdminUser, str | None]:
    """Return the account and, only if it was just created, its temporary password."""
    user = await _user(session, email)
    if user is not None:
        if user.status != "active":
            raise SystemExit("This administrator is disabled.")
        return user, None
    user = AdminUser(
        id=uuid.uuid4(),
        external_subject=local.external_subject(email),
        email=email,
        status="active",
    )
    session.add(user)
    await session.flush()
    return user, await local.set_temporary_password(session, user.id)


def _membership(organization_id: uuid.UUID, user_id: uuid.UUID, role: str) -> AdminMembership:
    return AdminMembership(
        id=uuid.uuid4(),
        organization_id=organization_id,
        admin_user_id=user_id,
        role=role,
        status="active",
    )


async def create_owner(session: AsyncSession, name: str, slug: str, email: str) -> str | None:
    if await session.scalar(select(Organization.id).where(Organization.slug == slug)):
        raise SystemExit(f"Organization '{slug}' already exists.")
    user, password = await _ensure_user(session, email)
    organization = Organization(id=uuid.uuid4(), name=name, slug=slug, status="active")
    session.add(organization)
    await session.flush()
    session.add(_membership(organization.id, user.id, "owner"))
    session.add(
        _event(organization.id, "organization.bootstrap_completed", membership_role="owner")
    )
    return password


async def add_member(session: AsyncSession, slug: str, email: str, role: str) -> str | None:
    organization_id = await session.scalar(select(Organization.id).where(Organization.slug == slug))
    if organization_id is None:
        raise SystemExit(f"Organization '{slug}' does not exist.")
    user, password = await _ensure_user(session, email)
    if await session.scalar(
        select(AdminMembership.id).where(
            AdminMembership.organization_id == organization_id,
            AdminMembership.admin_user_id == user.id,
        )
    ):
        raise SystemExit(f"{email} is already a member of '{slug}'.")
    session.add(_membership(organization_id, user.id, role))
    session.add(_event(organization_id, "membership.created", membership_role=role))
    return password


async def reset_password(session: AsyncSession, email: str) -> str:
    user = await _user(session, email)
    if user is None:
        raise SystemExit(f"There is no built-in administrator {email}.")
    password = await local.set_temporary_password(session, user.id)
    organizations = await session.scalars(
        select(AdminMembership.organization_id).where(AdminMembership.admin_user_id == user.id)
    )
    for organization_id in organizations.all():
        session.add(_event(organization_id, "admin.password_reset"))
    return password


async def _run(arguments: argparse.Namespace) -> None:
    settings = get_settings()
    if settings.admin_login != "local":
        raise SystemExit("Built-in sign-in is off. Set ADMIN_LOGIN=local and restart first.")
    try:
        email = local.normalize_email(arguments.email)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    engine, factory = create_database_resources(settings)
    try:
        async with factory() as session, session.begin():
            password: str | None
            if arguments.command == "create-owner":
                slug = arguments.slug or slugify(arguments.organization)
                password = await create_owner(session, arguments.organization, slug, email)
                print(f"Created organization '{slug}' with owner {email}.")
            elif arguments.command == "add-member":
                password = await add_member(
                    session, arguments.organization_slug, email, arguments.role
                )
                print(f"Added {email} to '{arguments.organization_slug}' as {arguments.role}.")
            else:
                password = await reset_password(session, email)
                print(f"Reset the password of {email} and ended their sessions.")
    finally:
        await engine.dispose()
    if password is None:
        print("They already have an account: sign in with the existing password.")
        return
    print(f"\n  Temporary password: {password}\n")
    print("Shown once. Sign in at /admin within 7 days; you will choose a new password.")


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    owner = commands.add_parser("create-owner", help="create an organization and its owner")
    owner.add_argument("--organization", required=True, help="organization name")
    owner.add_argument("--slug", help="short identifier (default: from the name)")
    owner.add_argument("--email", required=True)
    member = commands.add_parser("add-member", help="add an administrator to an organization")
    member.add_argument("--organization-slug", required=True)
    member.add_argument("--email", required=True)
    member.add_argument("--role", choices=ROLES, required=True)
    reset = commands.add_parser("reset-password", help="issue a new temporary password")
    reset.add_argument("--email", required=True)
    asyncio.run(_run(parser.parse_args()))


if __name__ == "__main__":
    main()
