#!/usr/bin/env bash
# Print the evaluation Vault root token (to sign in to the UI at http://127.0.0.1:8200).
# Evaluation only: production Vaults must not keep a root token around.
set -euo pipefail
cd "$(dirname "$0")/../.."
docker compose -f compose.yaml -f compose.vault.yaml run --rm -T --no-deps --entrypoint sh vault-init -c \
  'tr -d "\n " < /vault-keys/init.json | sed -n "s/.*\"root_token\":\"\([^\"]*\)\".*/\1/p"'
