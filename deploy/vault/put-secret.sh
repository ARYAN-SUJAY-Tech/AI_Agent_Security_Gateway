#!/usr/bin/env bash
# Store a secret in the evaluation Vault without putting it in shell history.
#
#   deploy/vault/put-secret.sh asg/<organization_id>/billing token
#   (you are prompted for the value; nothing is echoed)
#
# Then bind it to an upstream with secret_ref "vault:asg/<organization_id>/billing#token".
# Set COMPOSE_PROJECT_NAME if your stack does not use the default project name.
set -euo pipefail
if [ $# -ne 2 ]; then
  echo "usage: $0 <path under secret/, e.g. asg/<org-id>/billing> <key, e.g. token>" >&2
  exit 2
fi
path="$1"; key="$2"
if [ -t 0 ]; then
  read -r -s -p "Value for ${path}#${key}: " value; echo
else
  value="$(cat)"   # allow piping from a password manager
fi
if [ -z "$value" ]; then
  echo "Refusing to store an empty value" >&2
  exit 1
fi
cd "$(dirname "$0")/../.."
printf '%s' "$value" | docker compose -f compose.yaml -f compose.vault.yaml run --rm -T --no-deps \
  --entrypoint sh vault-init /store-secret.sh "$path" "$key"
