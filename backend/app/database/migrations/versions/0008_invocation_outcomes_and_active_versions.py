"""Invocation outcome states and explicit active tool versions (Milestone 6).

* ``audit_events.outcome`` gains ``unknown`` for invocations whose upstream
  outcome cannot be established (ADR 0008). Audit rows stay append-only.
* A partial index supports the reconciler that finds ``tool.dispatch``
  events without a terminal ``tool.execution`` event.
* ``tools.active_version_id`` is the single explicit active version of a
  tool (ADR 0009). The composite foreign key guarantees the version belongs
  to the same tool and organization. Existing tools are backfilled: the
  highest existing version becomes active, and tools without any version get
  a version 1 snapshot of their current row so behaviour is unchanged.
"""

from alembic import op

revision = "0008_invocation_outcomes"
down_revision = "0007_credential_rotation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE audit_events DROP CONSTRAINT ck_audit_events_outcome")
    op.execute(
        "ALTER TABLE audit_events ADD CONSTRAINT ck_audit_events_outcome "
        "CHECK (outcome IN ('success', 'denied', 'failure', 'error', 'unknown'))"
    )
    op.execute(
        "CREATE INDEX ix_audit_tool_dispatch_time ON audit_events (occurred_at) "
        "WHERE event_type = 'tool.dispatch'"
    )

    op.execute(
        "ALTER TABLE tool_versions ADD CONSTRAINT uq_tool_versions_id_tool_org "
        "UNIQUE (id, tool_id, organization_id)"
    )
    op.execute("ALTER TABLE tools ADD COLUMN active_version_id UUID")
    op.execute(
        "ALTER TABLE tools ADD CONSTRAINT fk_tools_active_version "
        "FOREIGN KEY (active_version_id, id, organization_id) "
        "REFERENCES tool_versions (id, tool_id, organization_id)"
    )
    op.execute(
        "INSERT INTO tool_versions "
        "(id, organization_id, tool_id, version_number, input_schema, output_schema, "
        "configuration, change_summary) "
        "SELECT gen_random_uuid(), t.organization_id, t.id, 1, t.input_schema, t.output_schema, "
        "t.configuration, 'Backfilled by 0008 from the tool row' "
        "FROM tools t WHERE NOT EXISTS "
        "(SELECT 1 FROM tool_versions v WHERE v.tool_id = t.id "
        "AND v.organization_id = t.organization_id)"
    )
    op.execute(
        "UPDATE tools t SET active_version_id = latest.id FROM ("
        "SELECT DISTINCT ON (organization_id, tool_id) id, tool_id, organization_id "
        "FROM tool_versions ORDER BY organization_id, tool_id, version_number DESC"
        ") latest WHERE latest.tool_id = t.id AND latest.organization_id = t.organization_id"
    )
    op.execute(
        "ALTER TABLE tools ADD CONSTRAINT ck_tools_active_requires_version "
        "CHECK (status <> 'active' OR active_version_id IS NOT NULL)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE tools DROP CONSTRAINT IF EXISTS ck_tools_active_requires_version")
    op.execute("ALTER TABLE tools DROP CONSTRAINT IF EXISTS fk_tools_active_version")
    op.execute("ALTER TABLE tools DROP COLUMN IF EXISTS active_version_id")
    op.execute("ALTER TABLE tool_versions DROP CONSTRAINT IF EXISTS uq_tool_versions_id_tool_org")
    op.execute("DROP INDEX IF EXISTS ix_audit_tool_dispatch_time")
    op.execute("ALTER TABLE audit_events DROP CONSTRAINT ck_audit_events_outcome")
    # Rows recorded with 'unknown' cannot be rewritten (append-only), so the
    # downgrade keeps the wider constraint if any exist.
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM audit_events WHERE outcome = 'unknown') THEN "
        "ALTER TABLE audit_events ADD CONSTRAINT ck_audit_events_outcome "
        "CHECK (outcome IN ('success', 'denied', 'failure', 'error', 'unknown')); "
        "ELSE "
        "ALTER TABLE audit_events ADD CONSTRAINT ck_audit_events_outcome "
        "CHECK (outcome IN ('success', 'denied', 'failure', 'error')); "
        "END IF; END $$"
    )
