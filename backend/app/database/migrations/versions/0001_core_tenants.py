"""Create the 0001 core tenants schema segment."""

from alembic import op

revision = "0001_core_tenants"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TABLE organizations (\n\tid UUID NOT NULL, \n\tname VARCHAR(200) NOT NULL, \n\tslug VARCHAR(100) NOT NULL, \n\tstatus VARCHAR(20) DEFAULT 'active' NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_organizations_status CHECK (status IN ('active', 'suspended')), \n\tUNIQUE (slug)\n)"
    )
    op.execute(
        "CREATE TABLE admin_users (\n\tid UUID NOT NULL, \n\texternal_subject VARCHAR(255) NOT NULL, \n\temail VARCHAR(320), \n\tdisplay_name VARCHAR(200), \n\tstatus VARCHAR(20) DEFAULT 'active' NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_admin_users_status CHECK (status IN ('active', 'disabled')), \n\tUNIQUE (external_subject)\n)"
    )
    op.execute(
        "CREATE TABLE admin_memberships (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tadmin_user_id UUID NOT NULL, \n\trole VARCHAR(30) NOT NULL, \n\tstatus VARCHAR(20) DEFAULT 'active' NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_admin_memberships_role CHECK (role IN ('owner', 'admin', 'operator', 'auditor')), \n\tCONSTRAINT ck_admin_memberships_status CHECK (status IN ('active', 'disabled')), \n\tCONSTRAINT uq_admin_memberships_org_user UNIQUE (organization_id, admin_user_id), \n\tCONSTRAINT uq_admin_memberships_id_org UNIQUE (id, organization_id), \n\tCONSTRAINT fk_admin_memberships_organization FOREIGN KEY(organization_id) REFERENCES organizations (id), \n\tCONSTRAINT fk_admin_memberships_admin_user FOREIGN KEY(admin_user_id) REFERENCES admin_users (id)\n)"
    )


def downgrade() -> None:
    op.drop_table("admin_memberships")
    op.drop_table("admin_users")
    op.drop_table("organizations")
