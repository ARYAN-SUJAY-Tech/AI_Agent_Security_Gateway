"""Create the 0002 agent identity schema segment."""

from alembic import op

revision = "0002_agent_identity"
down_revision = "0001_core_tenants"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TABLE agents (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tname VARCHAR(200) NOT NULL, \n\tdescription TEXT, \n\towner_admin_membership_id UUID, \n\tstatus VARCHAR(20) DEFAULT 'pending' NOT NULL, \n\tframework VARCHAR(100), \n\truntime_metadata JSONB DEFAULT '{}'::jsonb NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\tactivated_at TIMESTAMP WITH TIME ZONE, \n\tdisabled_at TIMESTAMP WITH TIME ZONE, \n\trevoked_at TIMESTAMP WITH TIME ZONE, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_agents_status CHECK (status IN ('pending', 'active', 'disabled', 'revoked')), \n\tCONSTRAINT uq_agents_id_org UNIQUE (id, organization_id), \n\tCONSTRAINT fk_agents_owner_membership_org FOREIGN KEY(owner_admin_membership_id, organization_id) REFERENCES admin_memberships (id, organization_id), \n\tCONSTRAINT fk_agents_organization FOREIGN KEY(organization_id) REFERENCES organizations (id)\n)"
    )
    op.execute("CREATE INDEX ix_agents_org_status ON agents (organization_id, status)")
    op.execute(
        "CREATE TABLE agent_credentials (\n\tid UUID NOT NULL, \n\torganization_id UUID NOT NULL, \n\tagent_id UUID NOT NULL, \n\tcredential_type VARCHAR(30) NOT NULL, \n\tcredential_fingerprint VARCHAR(255) NOT NULL, \n\tsecret_hash TEXT, \n\tpublic_key_pem TEXT, \n\texternal_issuer VARCHAR(255), \n\texternal_subject VARCHAR(255), \n\tstatus VARCHAR(20) DEFAULT 'active' NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n\texpires_at TIMESTAMP WITH TIME ZONE, \n\trevoked_at TIMESTAMP WITH TIME ZONE, \n\tlast_used_at TIMESTAMP WITH TIME ZONE, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_agent_credentials_type CHECK (credential_type IN ('opaque_secret', 'public_key', 'external_subject')), \n\tCONSTRAINT ck_agent_credentials_status CHECK (status IN ('active', 'revoked', 'expired')), \n\tCONSTRAINT ck_agent_credentials_material_by_type CHECK ((credential_type = 'opaque_secret' AND secret_hash IS NOT NULL AND public_key_pem IS NULL AND external_issuer IS NULL AND external_subject IS NULL) OR (credential_type = 'public_key' AND public_key_pem IS NOT NULL AND secret_hash IS NULL AND external_issuer IS NULL AND external_subject IS NULL) OR (credential_type = 'external_subject' AND external_issuer IS NOT NULL AND external_subject IS NOT NULL AND secret_hash IS NULL AND public_key_pem IS NULL)), \n\tCONSTRAINT uq_agent_credentials_org_fingerprint UNIQUE (organization_id, credential_fingerprint), \n\tCONSTRAINT uq_agent_credentials_id_org_agent UNIQUE (id, organization_id, agent_id), \n\tCONSTRAINT fk_agent_credentials_agent_org FOREIGN KEY(agent_id, organization_id) REFERENCES agents (id, organization_id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_agent_credentials_agent_status ON agent_credentials (organization_id, agent_id, status)"
    )


def downgrade() -> None:
    op.drop_table("agent_credentials")
    op.drop_table("agents")
