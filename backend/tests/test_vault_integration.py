"""Real HashiCorp Vault integration (KV v2). Opt-in.

    docker run -d --name asg-test-vault --cap-add=IPC_LOCK \\
      -e VAULT_DEV_ROOT_TOKEN_ID=test-root -p 127.0.0.1:58200:8200 hashicorp/vault:1.20
    ASG_TEST_VAULT_ADDR=http://127.0.0.1:58200 ASG_TEST_VAULT_TOKEN=test-root pytest ...
"""

from __future__ import annotations

import os
import uuid
from types import SimpleNamespace

import httpx
import pytest

from app.core.config import Settings
from app.mcp_gateway.destinations import Destination
from app.upstream_secrets.providers import SecretError, VaultSecretProvider, parse_secret_ref
from app.upstream_secrets.resolver import CredentialResolver

VAULT_ADDR = os.getenv("ASG_TEST_VAULT_ADDR")
VAULT_TOKEN = os.getenv("ASG_TEST_VAULT_TOKEN")
pytestmark = pytest.mark.skipif(
    not (VAULT_ADDR and VAULT_TOKEN),
    reason="set ASG_TEST_VAULT_ADDR and ASG_TEST_VAULT_TOKEN to a disposable Vault dev server",
)


def write_secret(path: str, data: dict[str, str]) -> int:
    assert VAULT_ADDR and VAULT_TOKEN
    response = httpx.post(
        f"{VAULT_ADDR}/v1/secret/data/{path}",
        headers={"X-Vault-Token": VAULT_TOKEN},
        json={"data": data},
        timeout=10,
    )
    response.raise_for_status()
    return int(response.json()["data"]["version"])


@pytest.fixture
def settings(tmp_path) -> Settings:
    token_file = tmp_path / "vault-token"
    token_file.write_text(VAULT_TOKEN or "")
    return Settings(
        app_env="test",
        secret_provider="vault",
        vault_addr=VAULT_ADDR,
        vault_token_file=str(token_file),
        secret_cache_ttl_seconds=0,
    )


async def test_real_vault_resolution_rotation_and_errors(settings):
    organization_id = uuid.uuid4()
    path = f"asg/{organization_id}/billing"
    write_secret(path, {"token": "vault-value-1"})
    provider = VaultSecretProvider(settings)
    try:
        assert await provider.healthy() is True
        ref = parse_secret_ref(f"vault:{path}#token")
        assert (await provider.fetch(ref)).get_secret_value() == "vault-value-1"
        assert write_secret(path, {"token": "vault-value-2"}) == 2  # rotate in Vault
        assert (await provider.fetch(ref)).get_secret_value() == "vault-value-2"
        with pytest.raises(SecretError, match="SECRET_NOT_FOUND"):
            await provider.fetch(parse_secret_ref(f"vault:asg/{organization_id}/missing#token"))
        with pytest.raises(SecretError, match="SECRET_NOT_FOUND"):
            await provider.fetch(parse_secret_ref(f"vault:{path}#absent"))
    finally:
        await provider.aclose()


async def test_real_vault_bad_token_is_access_denied(settings, tmp_path):
    bad = tmp_path / "bad-token"
    bad.write_text("not-a-real-token")
    provider = VaultSecretProvider(settings.model_copy(update={"vault_token_file": str(bad)}))
    try:
        with pytest.raises(SecretError, match="SECRET_ACCESS_DENIED"):
            await provider.fetch(parse_secret_ref(f"vault:asg/{uuid.uuid4()}/x#k"))
    finally:
        await provider.aclose()


async def test_real_vault_through_the_resolver(settings):
    organization_id = uuid.uuid4()
    write_secret(f"asg/{organization_id}/crm", {"api_key": "crm-key"})
    resolver = CredentialResolver(settings)
    binding = SimpleNamespace(
        id=uuid.uuid4(),
        organization_id=organization_id,
        kind="header",
        header_name="X-Api-Key",
        secret_ref=f"vault:asg/{organization_id}/crm#api_key",
        destination="https://crm.example.com:443",
        status="active",
    )
    resolved = await resolver.resolve(binding, Destination("https", "crm.example.com", 443))
    assert resolved.headers == {"x-api-key": "crm-key"}
