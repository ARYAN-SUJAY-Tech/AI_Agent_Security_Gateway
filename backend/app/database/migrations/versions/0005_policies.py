"""Create the 0005 policies schema segment."""

from alembic import op

revision = "0005_policies"
down_revision = "0004_tool_registry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TABLE policies (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tname VARCHAR(200) NOT NULL, \n\tdescription TEXT, \n\tstatus VARCHAR(20) DEFAULT 'draft' NOT NULL, \n\teffect VARCHAR(10) NOT NULL, \n\tpriority INTEGER DEFAULT 100 NOT NULL, \n\tpolicy_definition JSONB NOT NULL, \n\tversion_number INTEGER DEFAULT 1 NOT NULL, \n\tcreated_by_admin_membership_id UUID, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tactivated_at TIMESTAMP WITH TIME ZONE, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_policies_status CHECK (status IN ('draft', 'active', 'disabled', 'retired')), \n\tCONSTRAINT ck_policies_effect CHECK (effect IN ('allow', 'deny')), \n\tCONSTRAINT ck_policies_version_number CHECK (version_number > 0), \n\tCONSTRAINT fk_policies_creator_org FOREIGN KEY(created_by_admin_membership_id, organization_id) REFERENCES admin_memberships (id, organization_id), \n\tCONSTRAINT uq_policies_org_name_version UNIQUE (organization_id, name, version_number), \n\tCONSTRAINT uq_policies_id_org UNIQUE (id, organization_id), \n\tCONSTRAINT fk_policies_organization FOREIGN KEY(organization_id) REFERENCES organizations (id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_policies_org_status_priority ON policies (organization_id, status, priority)"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_policies_one_active_version_per_name ON policies (organization_id, name) WHERE status = 'active'"
    )

    # Policy definition fields are immutable; activation metadata may transition.
    op.execute("""CREATE FUNCTION asg_guard_policy_version_mutation() RETURNS trigger AS $$
    BEGIN
      IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'policy versions cannot be deleted' USING ERRCODE = '55000'; END IF;
      IF ROW(NEW.organization_id, NEW.name, NEW.description, NEW.effect, NEW.priority, NEW.policy_definition, NEW.version_number, NEW.created_by_admin_membership_id, NEW.created_at)
         IS DISTINCT FROM ROW(OLD.organization_id, OLD.name, OLD.description, OLD.effect, OLD.priority, OLD.policy_definition, OLD.version_number, OLD.created_by_admin_membership_id, OLD.created_at) THEN
        RAISE EXCEPTION 'policy version definition is immutable; create a new version' USING ERRCODE = '55000';
      END IF;
      RETURN NEW;
    END;
    $$ LANGUAGE plpgsql""")
    op.execute(
        "CREATE TRIGGER trg_policies_immutable_definition BEFORE UPDATE OR DELETE ON policies FOR EACH ROW EXECUTE FUNCTION asg_guard_policy_version_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_policies_immutable_definition ON policies")
    op.execute("DROP FUNCTION IF EXISTS asg_guard_policy_version_mutation()")
    op.drop_table("policies")
