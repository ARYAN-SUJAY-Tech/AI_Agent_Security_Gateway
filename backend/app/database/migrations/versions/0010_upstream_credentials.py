"""Upstream credential bindings (Milestone 8, ADR 0011).

``upstream_credentials`` binds a *reference* to a secret (never the secret)
to one organization, one upstream and the exact destination origin the
upstream had when the binding was made. At most one binding per upstream is
active. Bindings are immutable except for revocation, which a trigger
enforces; rotation creates a new row that points at the one it replaced.
"""

from alembic import op

revision = "0010_upstream_credentials"
down_revision = "0009_tool_governance"
branch_labels = None
depends_on = None

_GUARD = """
CREATE FUNCTION asg_upstream_credentials_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'upstream credential bindings cannot be deleted' USING ERRCODE = '55000';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
        OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
        OR NEW.upstream_server_id IS DISTINCT FROM OLD.upstream_server_id
        OR NEW.kind IS DISTINCT FROM OLD.kind
        OR NEW.secret_ref IS DISTINCT FROM OLD.secret_ref
        OR NEW.header_name IS DISTINCT FROM OLD.header_name
        OR NEW.oauth_token_url IS DISTINCT FROM OLD.oauth_token_url
        OR NEW.oauth_client_id IS DISTINCT FROM OLD.oauth_client_id
        OR NEW.oauth_scope IS DISTINCT FROM OLD.oauth_scope
        OR NEW.oauth_resource IS DISTINCT FROM OLD.oauth_resource
        OR NEW.oauth_client_auth IS DISTINCT FROM OLD.oauth_client_auth
        OR NEW.destination IS DISTINCT FROM OLD.destination
        OR NEW.rotated_from_id IS DISTINCT FROM OLD.rotated_from_id
        OR NEW.created_by_admin_membership_id IS DISTINCT FROM OLD.created_by_admin_membership_id
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION 'upstream credential bindings are immutable' USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'revoked' AND NEW.status IS DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION 'revoked credential bindings cannot be reactivated' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql
"""


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE upstream_credentials (
            id UUID NOT NULL PRIMARY KEY,
            organization_id UUID NOT NULL,
            upstream_server_id UUID NOT NULL,
            kind VARCHAR(40) NOT NULL,
            secret_ref TEXT NOT NULL,
            header_name VARCHAR(100),
            oauth_token_url TEXT,
            oauth_client_id VARCHAR(255),
            oauth_scope VARCHAR(1000),
            oauth_resource TEXT,
            oauth_client_auth VARCHAR(30),
            destination VARCHAR(300) NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'active',
            rotated_from_id UUID,
            created_by_admin_membership_id UUID,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            revoked_at TIMESTAMP WITH TIME ZONE,
            revoked_reason VARCHAR(100),
            CONSTRAINT ck_upstream_credentials_kind
                CHECK (kind IN ('bearer', 'header', 'oauth2_client_credentials')),
            CONSTRAINT ck_upstream_credentials_status CHECK (status IN ('active', 'revoked')),
            CONSTRAINT ck_upstream_credentials_shape CHECK (
                (kind <> 'header' OR header_name IS NOT NULL)
                AND (kind <> 'oauth2_client_credentials'
                     OR (oauth_token_url IS NOT NULL AND oauth_client_id IS NOT NULL
                         AND oauth_client_auth IN ('client_secret_basic', 'client_secret_post')))
            ),
            CONSTRAINT ck_upstream_credentials_revocation
                CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
            CONSTRAINT uq_upstream_credentials_id_org UNIQUE (id, organization_id),
            CONSTRAINT fk_upstream_credentials_upstream_org
                FOREIGN KEY (upstream_server_id, organization_id)
                REFERENCES upstream_servers (id, organization_id),
            CONSTRAINT fk_upstream_credentials_rotated_from_org
                FOREIGN KEY (rotated_from_id, organization_id)
                REFERENCES upstream_credentials (id, organization_id),
            CONSTRAINT fk_upstream_credentials_creator_org
                FOREIGN KEY (created_by_admin_membership_id, organization_id)
                REFERENCES admin_memberships (id, organization_id)
        )
        """
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_upstream_credentials_one_active ON upstream_credentials "
        "(organization_id, upstream_server_id) WHERE status = 'active'"
    )
    op.execute(_GUARD)
    op.execute(
        "CREATE TRIGGER trg_upstream_credentials_guard BEFORE UPDATE OR DELETE "
        "ON upstream_credentials FOR EACH ROW EXECUTE FUNCTION asg_upstream_credentials_guard()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_upstream_credentials_guard ON upstream_credentials")
    op.execute("DROP FUNCTION IF EXISTS asg_upstream_credentials_guard()")
    op.execute("DROP TABLE IF EXISTS upstream_credentials")
