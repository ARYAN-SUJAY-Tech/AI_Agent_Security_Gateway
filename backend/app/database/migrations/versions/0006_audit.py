"""Create the 0006 audit schema segment."""

from alembic import op

revision = "0006_audit"
down_revision = "0005_policies"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TABLE audit_events (\n\tid UUID NOT NULL, \n\torganization_id UUID, \n\tactor_type VARCHAR(30) NOT NULL, \n\tactor_id UUID, \n\tagent_id UUID, \n\tcredential_id UUID, \n\tevent_type VARCHAR(100) NOT NULL, \n\toutcome VARCHAR(20) NOT NULL, \n\treason_code VARCHAR(100), \n\ttool_id UUID, \n\ttool_version_id UUID, \n\tpolicy_id UUID, \n\tpolicy_version INTEGER, \n\tcorrelation_id UUID NOT NULL, \n\trequest_id VARCHAR(255), \n\tresource_type VARCHAR(100), \n\tresource_reference_hash VARCHAR(128), \n\tmetadata JSONB DEFAULT '{}'::jsonb NOT NULL, \n\toccurred_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_audit_events_actor_type CHECK (actor_type IN ('agent', 'admin', 'system', 'anonymous')), \n\tCONSTRAINT ck_audit_events_outcome CHECK (outcome IN ('success', 'denied', 'failure', 'error')), \n\tCONSTRAINT ck_audit_events_reference_context CHECK ((actor_type <> 'agent' OR (organization_id IS NOT NULL AND agent_id IS NOT NULL)) AND (agent_id IS NULL OR organization_id IS NOT NULL) AND (credential_id IS NULL OR (organization_id IS NOT NULL AND agent_id IS NOT NULL)) AND (tool_id IS NULL OR organization_id IS NOT NULL) AND (tool_version_id IS NULL OR organization_id IS NOT NULL) AND (policy_id IS NULL OR organization_id IS NOT NULL)), \n\tCONSTRAINT fk_audit_events_agent_org FOREIGN KEY(agent_id, organization_id) REFERENCES agents (id, organization_id), \n\tCONSTRAINT fk_audit_events_credential_org_agent FOREIGN KEY(credential_id, organization_id, agent_id) REFERENCES agent_credentials (id, organization_id, agent_id), \n\tCONSTRAINT fk_audit_events_tool_org FOREIGN KEY(tool_id, organization_id) REFERENCES tools (id, organization_id), \n\tCONSTRAINT fk_audit_events_tool_version_org FOREIGN KEY(tool_version_id, organization_id) REFERENCES tool_versions (id, organization_id), \n\tCONSTRAINT fk_audit_events_policy_org FOREIGN KEY(policy_id, organization_id) REFERENCES policies (id, organization_id), \n\tCONSTRAINT fk_audit_events_organization FOREIGN KEY(organization_id) REFERENCES organizations (id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_audit_agent_time ON audit_events (organization_id, agent_id, occurred_at DESC)"
    )
    op.execute("CREATE INDEX ix_audit_correlation ON audit_events (correlation_id)")
    op.execute("CREATE INDEX ix_audit_event_type_time ON audit_events (event_type, occurred_at)")
    op.execute("CREATE INDEX ix_audit_org_time ON audit_events (organization_id, occurred_at DESC)")

    # Enforce append-only audit semantics even when a dev DB role owns the table.
    op.execute("""CREATE FUNCTION asg_reject_audit_mutation() RETURNS trigger AS $$
    BEGIN RAISE EXCEPTION 'audit events are append-only' USING ERRCODE = '55000'; END;
    $$ LANGUAGE plpgsql""")
    op.execute(
        "CREATE TRIGGER trg_audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION asg_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER trg_audit_events_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION asg_reject_audit_mutation()"
    )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_events FROM PUBLIC")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON audit_events")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events")
    op.execute("DROP FUNCTION IF EXISTS asg_reject_audit_mutation()")
    op.drop_table("audit_events")
