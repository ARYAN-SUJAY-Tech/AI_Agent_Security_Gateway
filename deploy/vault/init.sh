#!/bin/sh
# Evaluation Vault bootstrap (runs on every `up`; idempotent).
#
# First run: initialise with ONE unseal key and store it, with the root token,
# in the vault_keys volume. That is convenient and NOT production-grade: in
# production use your organization's Vault with auto-unseal and no stored keys.
# Every run: unseal, ensure KV v2 at secret/, write the read-only gateway
# policy, and issue a fresh gateway token into the vault_token volume.
set -eu
export VAULT_ADDR="${VAULT_ADDR:-http://vault:8200}"
KEYS=/vault-keys/init.json
PREFIX="${SECRET_PATH_PREFIX:-asg}"

for _ in $(seq 1 60); do
  if wget -qO- "$VAULT_ADDR/v1/sys/health?uninitcode=200&sealedcode=200&standbycode=200" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if [ ! -s "$KEYS" ]; then
  echo "Initialising evaluation Vault"
  umask 077
  vault operator init -key-shares=1 -key-threshold=1 -format=json > "$KEYS.tmp"
  mv "$KEYS.tmp" "$KEYS"
fi
UNSEAL_KEY=$(sed -n 's/.*"unseal_keys_b64": *\[ *"\([^"]*\)".*/\1/p' "$KEYS" | head -n1)
[ -n "$UNSEAL_KEY" ] || UNSEAL_KEY=$(tr -d '\n ' < "$KEYS" | sed -n 's/.*"unseal_keys_b64":\["\([^"]*\)".*/\1/p')
ROOT_TOKEN=$(tr -d '\n ' < "$KEYS" | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')
if [ -z "$UNSEAL_KEY" ] || [ -z "$ROOT_TOKEN" ]; then
  echo "Cannot read $KEYS" >&2
  exit 1
fi

if vault status >/dev/null 2>&1; then :; else
  vault operator unseal "$UNSEAL_KEY" >/dev/null
fi
export VAULT_TOKEN="$ROOT_TOKEN"

if ! vault secrets list -format=json | grep -q '"secret/"'; then
  vault secrets enable -path=secret -version=2 kv >/dev/null
fi

vault policy write asg-gateway - >/dev/null <<POLICY
# The gateway may only read secrets under ${PREFIX}/ (tenant paths below it).
path "secret/data/${PREFIX}/*" {
  capabilities = ["read"]
}
POLICY

TOKEN_FILE=/vault-token/token
if [ -s "$TOKEN_FILE" ]; then
  VAULT_TOKEN="$(cat "$TOKEN_FILE")" vault token revoke -self >/dev/null 2>&1 || true
fi
vault token create -policy=asg-gateway -orphan -ttl=768h -display-name=asg-gateway \
  -field=token > "$TOKEN_FILE.tmp"
chmod 0444 "$TOKEN_FILE.tmp" # readable by the gateway's non-root user, in this volume only
mv "$TOKEN_FILE.tmp" "$TOKEN_FILE"
echo "Evaluation Vault ready; gateway token issued (policy asg-gateway, read-only ${PREFIX}/*)"
