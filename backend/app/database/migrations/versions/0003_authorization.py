"""Create the 0003 authorization schema segment."""

from alembic import op

revision = "0003_authorization"
down_revision = "0002_agent_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TABLE permissions (\n\tid UUID NOT NULL, \n\tcode VARCHAR(160) NOT NULL, \n\tdescription TEXT NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tUNIQUE (code)\n)"
    )
    op.execute(
        "CREATE TABLE roles (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tname VARCHAR(100) NOT NULL, \n\tdescription TEXT, \n\tis_system BOOLEAN DEFAULT false NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT uq_roles_org_name UNIQUE (organization_id, name), \n\tCONSTRAINT uq_roles_id_org UNIQUE (id, organization_id), \n\tCONSTRAINT fk_roles_organization FOREIGN KEY(organization_id) REFERENCES organizations (id)\n)"
    )
    op.execute(
        "CREATE TABLE role_permissions (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\trole_id UUID NOT NULL, \n\tpermission_id UUID NOT NULL, \n\teffect VARCHAR(10) DEFAULT 'allow' NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_role_permissions_effect CHECK (effect IN ('allow', 'deny')), \n\tCONSTRAINT uq_role_permissions_role_perm_effect UNIQUE (role_id, permission_id, effect), \n\tCONSTRAINT fk_role_permissions_role_org FOREIGN KEY(role_id, organization_id) REFERENCES roles (id, organization_id), \n\tCONSTRAINT fk_role_permissions_permission FOREIGN KEY(permission_id) REFERENCES permissions (id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_role_permissions_role ON role_permissions (organization_id, role_id)"
    )
    op.execute(
        "CREATE TABLE agent_role_assignments (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tagent_id UUID NOT NULL, \n\trole_id UUID NOT NULL, \n\tassigned_by_admin_membership_id UUID, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\texpires_at TIMESTAMP WITH TIME ZONE, \n\tPRIMARY KEY (id), \n\tCONSTRAINT uq_agent_role_assignments_org_agent_role UNIQUE (organization_id, agent_id, role_id), \n\tCONSTRAINT fk_agent_role_assignments_agent_org FOREIGN KEY(agent_id, organization_id) REFERENCES agents (id, organization_id), \n\tCONSTRAINT fk_agent_role_assignments_role_org FOREIGN KEY(role_id, organization_id) REFERENCES roles (id, organization_id), \n\tCONSTRAINT fk_agent_role_assignments_assigner_org FOREIGN KEY(assigned_by_admin_membership_id, organization_id) REFERENCES admin_memberships (id, organization_id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_agent_role_assignments_agent ON agent_role_assignments (organization_id, agent_id)"
    )
    op.execute(
        "CREATE TABLE agent_permission_grants (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tagent_id UUID NOT NULL, \n\tpermission_id UUID NOT NULL, \n\teffect VARCHAR(10) NOT NULL, \n\tresource_type VARCHAR(100) NOT NULL, \n\tresource_scope JSONB NOT NULL, \n\tgranted_by_admin_membership_id UUID, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\texpires_at TIMESTAMP WITH TIME ZONE, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_agent_permission_grants_effect CHECK (effect IN ('allow', 'deny')), \n\tCONSTRAINT ck_agent_permission_grants_scope_mode CHECK (COALESCE(resource_scope->>'mode', '') IN ('allowlist', 'namespace')), \n\tCONSTRAINT ck_agent_permission_grants_scope_shape CHECK ((resource_scope->>'mode' <> 'allowlist' OR COALESCE(jsonb_typeof(resource_scope->'resource_ids'), '') = 'array') AND (resource_scope->>'mode' <> 'namespace' OR (COALESCE(jsonb_typeof(resource_scope->'namespace'), '') = 'string' AND length(resource_scope->>'namespace') > 0 AND position('*' in resource_scope->>'namespace') = 0))), \n\tCONSTRAINT fk_agent_permission_grants_agent_org FOREIGN KEY(agent_id, organization_id) REFERENCES agents (id, organization_id), \n\tCONSTRAINT fk_agent_permission_grants_grantor_org FOREIGN KEY(granted_by_admin_membership_id, organization_id) REFERENCES admin_memberships (id, organization_id), \n\tCONSTRAINT fk_agent_permission_grants_permission FOREIGN KEY(permission_id) REFERENCES permissions (id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_agent_permission_grants_agent ON agent_permission_grants (organization_id, agent_id, permission_id)"
    )
    op.execute(
        "CREATE INDEX ix_agent_permission_grants_scope ON agent_permission_grants USING gin (resource_scope)"
    )

    # Minimal canonical permission needed for gateway tool invocation.
    op.execute(
        "INSERT INTO permissions (id, code, description) VALUES (gen_random_uuid(), 'tool.invoke', 'Invoke an administrator-approved gateway tool') ON CONFLICT (code) DO NOTHING"
    )


def downgrade() -> None:
    op.drop_table("agent_permission_grants")
    op.drop_table("agent_role_assignments")
    op.drop_table("role_permissions")
    op.drop_table("roles")
    op.drop_table("permissions")
