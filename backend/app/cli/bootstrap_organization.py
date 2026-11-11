from __future__ import annotations

import argparse
import asyncio
import re
import uuid

from sqlalchemy import select

from app.core.config import get_settings
from app.database.models import AdminMembership, AdminUser, AuditEvent, Organization
from app.database.session import create_database_resources

_SLUG = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,98}[a-z0-9])?$")


async def _bootstrap(name: str, slug: str, issuer: str, subject: str, email: str | None) -> None:
    if not _SLUG.fullmatch(slug):
        raise SystemExit("Slug must be lowercase alphanumeric with internal hyphens.")
    external_subject = f"{issuer}|{subject}"
    if len(external_subject) > 255:
        raise SystemExit("Issuer/subject mapping exceeds database column length.")
    engine, factory = create_database_resources(get_settings())
    try:
        async with factory() as session, session.begin():
            existing_org = await session.scalar(
                select(Organization.id).where(Organization.slug == slug)
            )
            if existing_org is not None:
                raise SystemExit(
                    "Organization slug already exists; refusing to mutate existing tenant."
                )
            user = await session.scalar(
                select(AdminUser).where(AdminUser.external_subject == external_subject)
            )
            if user is None:
                user = AdminUser(
                    id=uuid.uuid4(), external_subject=external_subject, email=email, status="active"
                )
                session.add(user)
                await session.flush()
            elif user.status != "active":
                raise SystemExit("Mapped administrator is disabled; refusing bootstrap.")
            organization = Organization(id=uuid.uuid4(), name=name, slug=slug, status="active")
            session.add(organization)
            await session.flush()
            session.add(
                AdminMembership(
                    id=uuid.uuid4(),
                    organization_id=organization.id,
                    admin_user_id=user.id,
                    role="owner",
                    status="active",
                )
            )
            session.add(
                AuditEvent(
                    organization_id=organization.id,
                    actor_type="system",
                    actor_id=None,
                    event_type="organization.bootstrap_completed",
                    outcome="success",
                    correlation_id=uuid.uuid4(),
                    metadata_json={"membership_role": "owner"},
                )
            )
            print(
                f"Created organization {organization.id} and owner membership for mapped OIDC subject."
            )
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bootstrap the first ASG organization and OIDC owner."
    )
    parser.add_argument("--name", required=True)
    parser.add_argument("--slug", required=True)
    parser.add_argument("--issuer", required=True, help="Exact trusted OIDC issuer URL")
    parser.add_argument("--subject", required=True, help="Exact OIDC sub claim for the owner")
    parser.add_argument("--email")
    args = parser.parse_args()
    asyncio.run(_bootstrap(args.name, args.slug, args.issuer, args.subject, args.email))


if __name__ == "__main__":
    main()
