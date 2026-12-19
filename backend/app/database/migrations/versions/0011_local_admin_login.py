"""Built-in administrator sign-in (ADR 0013).

``admin_local_credentials`` holds one scrypt password hash per local
administrator plus lockout state. ``admin_sessions`` holds SHA-256 digests of
opaque session tokens, so a database read never yields a usable token.
Both are used only with ``ADMIN_LOGIN=local``.
"""

from alembic import op

revision = "0011_local_admin_login"
down_revision = "0010_upstream_credentials"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE admin_local_credentials (
            admin_user_id UUID NOT NULL PRIMARY KEY,
            password_hash VARCHAR(255) NOT NULL,
            temporary_until TIMESTAMPTZ,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            CONSTRAINT fk_admin_local_credentials_user
                FOREIGN KEY (admin_user_id) REFERENCES admin_users (id),
            CONSTRAINT ck_admin_local_credentials_attempts CHECK (failed_attempts >= 0)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE admin_sessions (
            id UUID NOT NULL PRIMARY KEY,
            admin_user_id UUID NOT NULL,
            token_digest VARCHAR(64) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            expires_at TIMESTAMPTZ NOT NULL,
            CONSTRAINT uq_admin_sessions_token_digest UNIQUE (token_digest),
            CONSTRAINT fk_admin_sessions_user
                FOREIGN KEY (admin_user_id) REFERENCES admin_users (id)
        )
        """
    )
    op.execute("CREATE INDEX ix_admin_sessions_user ON admin_sessions (admin_user_id)")
    op.execute("CREATE INDEX ix_admin_sessions_expiry ON admin_sessions (expires_at)")


def downgrade() -> None:
    op.execute("DROP TABLE admin_sessions")
    op.execute("DROP TABLE admin_local_credentials")
