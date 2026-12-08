"""Control plane and tool governance (Milestone 7, ADR 0010).

* ``tool_proposals``: untrusted upstream tool definitions observed by
  discovery, pinned by a canonical SHA-256 digest.
* ``tool_versions`` gains a lifecycle (``proposed → approved → active →
  deprecated/quarantined → revoked``), the pinned upstream definition
  (description, annotations, digest, source proposal) and approval metadata.
  The definition stays immutable; only lifecycle columns may change, and only
  along allowed transitions, enforced by a trigger. At most one version per
  tool is ``active``.
* ``upstream_servers`` gains a terminal ``revoked`` status and, like
  ``tools``, a ``revision`` counter for optimistic concurrency.
"""

from alembic import op

revision = "0009_tool_governance"
down_revision = "0008_invocation_outcomes"
branch_labels = None
depends_on = None

_VERSION_STATES = "'proposed', 'approved', 'active', 'deprecated', 'quarantined', 'revoked'"

_GUARD_FUNCTION = """
CREATE FUNCTION asg_tool_versions_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'tool versions cannot be deleted' USING ERRCODE = '55000';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
        OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
        OR NEW.tool_id IS DISTINCT FROM OLD.tool_id
        OR NEW.version_number IS DISTINCT FROM OLD.version_number
        OR NEW.input_schema IS DISTINCT FROM OLD.input_schema
        OR NEW.output_schema IS DISTINCT FROM OLD.output_schema
        OR NEW.configuration IS DISTINCT FROM OLD.configuration
        OR NEW.change_summary IS DISTINCT FROM OLD.change_summary
        OR NEW.created_by_admin_membership_id IS DISTINCT FROM OLD.created_by_admin_membership_id
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
        OR NEW.description IS DISTINCT FROM OLD.description
        OR NEW.annotations IS DISTINCT FROM OLD.annotations
        OR NEW.definition_digest IS DISTINCT FROM OLD.definition_digest
        OR NEW.proposal_id IS DISTINCT FROM OLD.proposal_id
    THEN
        RAISE EXCEPTION 'published tool version definitions are immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
        (OLD.state = 'proposed' AND NEW.state IN ('approved', 'revoked'))
        OR (OLD.state = 'approved' AND NEW.state IN ('active', 'revoked'))
        OR (OLD.state = 'active' AND NEW.state IN ('deprecated', 'quarantined', 'revoked'))
        OR (OLD.state = 'deprecated' AND NEW.state IN ('active', 'quarantined', 'revoked'))
        OR (OLD.state = 'quarantined' AND NEW.state IN ('revoked'))
    ) THEN
        RAISE EXCEPTION 'invalid tool version transition % -> %', OLD.state, NEW.state
            USING ERRCODE = '55000';
    END IF;
    IF OLD.approved_by_admin_membership_id IS NOT NULL
        AND NEW.approved_by_admin_membership_id IS DISTINCT FROM OLD.approved_by_admin_membership_id
    THEN
        RAISE EXCEPTION 'tool version approval is immutable' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql
"""


def upgrade() -> None:
    # Upstream servers: terminal revocation and optimistic concurrency.
    op.execute("ALTER TABLE upstream_servers DROP CONSTRAINT ck_upstream_servers_status")
    op.execute(
        "ALTER TABLE upstream_servers ADD CONSTRAINT ck_upstream_servers_status "
        "CHECK (status IN ('active', 'disabled', 'revoked'))"
    )
    op.execute("ALTER TABLE upstream_servers ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")
    op.execute("ALTER TABLE upstream_servers ADD COLUMN revoked_at TIMESTAMP WITH TIME ZONE")
    op.execute("ALTER TABLE tools ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")

    # Untrusted discovered definitions.
    op.execute(
        """
        CREATE TABLE tool_proposals (
            id UUID NOT NULL PRIMARY KEY,
            organization_id UUID NOT NULL,
            upstream_server_id UUID NOT NULL,
            upstream_name VARCHAR(200) NOT NULL,
            definition JSONB NOT NULL,
            definition_digest VARCHAR(64) NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'pending',
            flags JSONB NOT NULL DEFAULT '[]'::jsonb,
            previous_proposal_id UUID,
            discovered_by_admin_membership_id UUID,
            decided_by_admin_membership_id UUID,
            decided_at TIMESTAMP WITH TIME ZONE,
            decision_reason TEXT,
            first_seen_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            CONSTRAINT ck_tool_proposals_status
                CHECK (status IN ('pending', 'accepted', 'rejected')),
            CONSTRAINT ck_tool_proposals_digest CHECK (definition_digest ~ '^[0-9a-f]{64}$'),
            CONSTRAINT uq_tool_proposals_id_org UNIQUE (id, organization_id),
            CONSTRAINT uq_tool_proposals_definition
                UNIQUE (organization_id, upstream_server_id, upstream_name, definition_digest),
            CONSTRAINT fk_tool_proposals_upstream_org FOREIGN KEY (upstream_server_id, organization_id)
                REFERENCES upstream_servers (id, organization_id),
            CONSTRAINT fk_tool_proposals_previous_org FOREIGN KEY (previous_proposal_id, organization_id)
                REFERENCES tool_proposals (id, organization_id),
            CONSTRAINT fk_tool_proposals_discoverer_org
                FOREIGN KEY (discovered_by_admin_membership_id, organization_id)
                REFERENCES admin_memberships (id, organization_id),
            CONSTRAINT fk_tool_proposals_decider_org
                FOREIGN KEY (decided_by_admin_membership_id, organization_id)
                REFERENCES admin_memberships (id, organization_id)
        )
        """
    )
    op.execute(
        "CREATE INDEX ix_tool_proposals_latest ON tool_proposals "
        "(organization_id, upstream_server_id, upstream_name, last_seen_at DESC)"
    )
    op.execute("CREATE INDEX ix_tool_proposals_status ON tool_proposals (organization_id, status)")

    # Tool version lifecycle and pinned definitions.
    op.execute("DROP TRIGGER trg_tool_versions_immutable ON tool_versions")
    op.execute(
        f"ALTER TABLE tool_versions ADD COLUMN state VARCHAR(20) NOT NULL DEFAULT 'proposed' "
        f"CONSTRAINT ck_tool_versions_state CHECK (state IN ({_VERSION_STATES}))"
    )
    for column in (
        "description TEXT",
        "annotations JSONB",
        "definition_digest VARCHAR(64)",
        "proposal_id UUID",
        "approved_by_admin_membership_id UUID",
        "approved_at TIMESTAMP WITH TIME ZONE",
        "state_changed_at TIMESTAMP WITH TIME ZONE",
        "state_reason VARCHAR(100)",
    ):
        op.execute(f"ALTER TABLE tool_versions ADD COLUMN {column}")
    op.execute(
        "ALTER TABLE tool_versions ADD CONSTRAINT fk_tool_versions_proposal_org "
        "FOREIGN KEY (proposal_id, organization_id) REFERENCES tool_proposals (id, organization_id)"
    )
    op.execute(
        "ALTER TABLE tool_versions ADD CONSTRAINT fk_tool_versions_approver_org "
        "FOREIGN KEY (approved_by_admin_membership_id, organization_id) "
        "REFERENCES admin_memberships (id, organization_id)"
    )
    op.execute(
        "ALTER TABLE tool_versions ADD CONSTRAINT ck_tool_versions_digest "
        "CHECK (definition_digest IS NULL OR definition_digest ~ '^[0-9a-f]{64}$')"
    )
    # Pre-governance versions were published by administrators: the tool's
    # active version becomes 'active', every other version 'approved'.
    op.execute(
        "UPDATE tool_versions v SET state = CASE WHEN EXISTS ("
        "SELECT 1 FROM tools t WHERE t.active_version_id = v.id AND t.status = 'active'"
        ") THEN 'active' ELSE 'approved' END, state_changed_at = now(), "
        "state_reason = 'BACKFILLED_0009'"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_tool_versions_one_active ON tool_versions "
        "(organization_id, tool_id) WHERE state = 'active'"
    )
    op.execute(_GUARD_FUNCTION)
    op.execute(
        "CREATE TRIGGER trg_tool_versions_guard BEFORE UPDATE OR DELETE ON tool_versions "
        "FOR EACH ROW EXECUTE FUNCTION asg_tool_versions_guard()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_tool_versions_guard ON tool_versions")
    op.execute("DROP FUNCTION IF EXISTS asg_tool_versions_guard()")
    op.execute("DROP INDEX IF EXISTS uq_tool_versions_one_active")
    for constraint in (
        "ck_tool_versions_digest",
        "fk_tool_versions_approver_org",
        "fk_tool_versions_proposal_org",
    ):
        op.execute(f"ALTER TABLE tool_versions DROP CONSTRAINT IF EXISTS {constraint}")
    for column in (
        "state_reason",
        "state_changed_at",
        "approved_at",
        "approved_by_admin_membership_id",
        "proposal_id",
        "definition_digest",
        "annotations",
        "description",
        "state",
    ):
        op.execute(f"ALTER TABLE tool_versions DROP COLUMN IF EXISTS {column}")
    op.execute(
        "CREATE TRIGGER trg_tool_versions_immutable BEFORE UPDATE OR DELETE ON tool_versions "
        "FOR EACH ROW EXECUTE FUNCTION asg_reject_immutable_row_mutation()"
    )
    op.execute("DROP TABLE IF EXISTS tool_proposals")
    op.execute("ALTER TABLE tools DROP COLUMN IF EXISTS revision")
    op.execute("ALTER TABLE upstream_servers DROP COLUMN IF EXISTS revoked_at")
    op.execute("ALTER TABLE upstream_servers DROP COLUMN IF EXISTS revision")
    op.execute("ALTER TABLE upstream_servers DROP CONSTRAINT ck_upstream_servers_status")
    # Revoked upstreams become disabled so the original constraint holds.
    op.execute("UPDATE upstream_servers SET status = 'disabled' WHERE status = 'revoked'")
    op.execute(
        "ALTER TABLE upstream_servers ADD CONSTRAINT ck_upstream_servers_status "
        "CHECK (status IN ('active', 'disabled'))"
    )
