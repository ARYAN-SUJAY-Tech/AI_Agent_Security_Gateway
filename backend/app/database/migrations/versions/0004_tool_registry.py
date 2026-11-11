"""Create the 0004 tool registry schema segment."""

from alembic import op

revision = "0004_tool_registry"
down_revision = "0003_authorization"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TABLE upstream_servers (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tname VARCHAR(200) NOT NULL, \n\ttransport VARCHAR(30) NOT NULL, \n\tendpoint_url TEXT, \n\tcommand_reference TEXT, \n\tcredential_secret_ref TEXT, \n\tstatus VARCHAR(20) DEFAULT 'disabled' NOT NULL, \n\tconfiguration JSONB DEFAULT '{}'::jsonb NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_upstream_servers_transport CHECK (transport IN ('streamable_http', 'stdio')), \n\tCONSTRAINT ck_upstream_servers_status CHECK (status IN ('active', 'disabled')), \n\tCONSTRAINT ck_upstream_servers_transport_config CHECK ((transport = 'streamable_http' AND endpoint_url IS NOT NULL AND command_reference IS NULL) OR (transport = 'stdio' AND command_reference IS NOT NULL AND endpoint_url IS NULL)), \n\tCONSTRAINT ck_upstream_servers_stdio_disabled_in_phase1 CHECK (transport <> 'stdio' OR status = 'disabled'), \n\tCONSTRAINT uq_upstream_servers_org_name UNIQUE (organization_id, name), \n\tCONSTRAINT uq_upstream_servers_id_org UNIQUE (id, organization_id), \n\tCONSTRAINT fk_upstream_servers_organization FOREIGN KEY(organization_id) REFERENCES organizations (id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_upstream_servers_org_status ON upstream_servers (organization_id, status)"
    )
    op.execute(
        "CREATE TABLE tools (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tupstream_server_id UUID NOT NULL, \n\tpublic_name VARCHAR(200) NOT NULL, \n\tupstream_name VARCHAR(200) NOT NULL, \n\tdescription TEXT, \n\tinput_schema JSONB NOT NULL, \n\toutput_schema JSONB, \n\tstatus VARCHAR(20) DEFAULT 'disabled' NOT NULL, \n\trisk_class VARCHAR(20) DEFAULT 'standard' NOT NULL, \n\ttimeout_ms INTEGER DEFAULT 15000 NOT NULL, \n\tconfiguration JSONB DEFAULT '{}'::jsonb NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_tools_status CHECK (status IN ('active', 'disabled')), \n\tCONSTRAINT ck_tools_risk_class CHECK (risk_class IN ('low', 'standard', 'high', 'critical')), \n\tCONSTRAINT ck_tools_timeout_ms CHECK (timeout_ms BETWEEN 100 AND 120000), \n\tCONSTRAINT fk_tools_upstream_org FOREIGN KEY(upstream_server_id, organization_id) REFERENCES upstream_servers (id, organization_id), \n\tCONSTRAINT uq_tools_org_public_name UNIQUE (organization_id, public_name), \n\tCONSTRAINT uq_tools_id_org UNIQUE (id, organization_id)\n)"
    )
    op.execute("CREATE INDEX ix_tools_org_status ON tools (organization_id, status)")
    op.execute("CREATE INDEX ix_tools_upstream ON tools (organization_id, upstream_server_id)")
    op.execute(
        "CREATE TABLE tool_versions (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\ttool_id UUID NOT NULL, \n\tversion_number INTEGER NOT NULL, \n\tinput_schema JSONB NOT NULL, \n\toutput_schema JSONB, \n\tconfiguration JSONB DEFAULT '{}'::jsonb NOT NULL, \n\tchange_summary TEXT, \n\tcreated_by_admin_membership_id UUID, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_tool_versions_version_number CHECK (version_number > 0), \n\tCONSTRAINT fk_tool_versions_tool_org FOREIGN KEY(tool_id, organization_id) REFERENCES tools (id, organization_id), \n\tCONSTRAINT fk_tool_versions_creator_org FOREIGN KEY(created_by_admin_membership_id, organization_id) REFERENCES admin_memberships (id, organization_id), \n\tCONSTRAINT uq_tool_versions_org_tool_version UNIQUE (organization_id, tool_id, version_number), \n\tCONSTRAINT uq_tool_versions_id_org UNIQUE (id, organization_id)\n)"
    )
    op.execute(
        "CREATE TABLE tool_permission_requirements (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\ttool_id UUID NOT NULL, \n\toperation VARCHAR(100) NOT NULL, \n\tpermission_id UUID NOT NULL, \n\tresource_type VARCHAR(100) NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT fk_tool_permission_requirements_tool_org FOREIGN KEY(tool_id, organization_id) REFERENCES tools (id, organization_id), \n\tCONSTRAINT uq_tool_permission_requirements_org_tool_operation UNIQUE (organization_id, tool_id, operation), \n\tCONSTRAINT fk_tool_permission_requirements_permission FOREIGN KEY(permission_id) REFERENCES permissions (id)\n)"
    )

    # Tool versions are immutable snapshots; changes create a new row.
    op.execute("""CREATE FUNCTION asg_reject_immutable_row_mutation() RETURNS trigger AS $$
    BEGIN RAISE EXCEPTION 'immutable records cannot be updated or deleted' USING ERRCODE = '55000'; END;
    $$ LANGUAGE plpgsql""")
    op.execute(
        "CREATE TRIGGER trg_tool_versions_immutable BEFORE UPDATE OR DELETE ON tool_versions FOR EACH ROW EXECUTE FUNCTION asg_reject_immutable_row_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_tool_versions_immutable ON tool_versions")
    op.execute("DROP FUNCTION IF EXISTS asg_reject_immutable_row_mutation()")
    op.drop_table("tool_permission_requirements")
    op.drop_table("tool_versions")
    op.drop_table("tools")
    op.drop_table("upstream_servers")
