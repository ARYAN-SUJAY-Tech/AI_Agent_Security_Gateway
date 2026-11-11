"""Add bounded credential overlap scheduling."""

import sqlalchemy as sa
from alembic import op

revision = "0007_credential_rotation"
down_revision = "0006_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "agent_credentials",
        sa.Column("revokes_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_agent_credentials_revokes_at",
        "agent_credentials",
        ["status", "revokes_at"],
        postgresql_where=sa.text("revokes_at IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_agent_credentials_revokes_at", table_name="agent_credentials")
    op.drop_column("agent_credentials", "revokes_at")
