#!/bin/sh
# Runs inside the throwaway vault-init container (see put-secret.sh).
# Reads the value from stdin into this container's /tmp (never into argv);
# the file is discarded when the --rm container exits.
set -eu
path="$1"; key="$2"
umask 077
cat > /tmp/value
if [ ! -s /tmp/value ]; then
  echo "Refusing to store an empty value" >&2
  exit 1
fi
VAULT_TOKEN=$(tr -d '\n ' < /vault-keys/init.json | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')
export VAULT_TOKEN
# patch keeps other keys at the path; put creates the path the first time.
if ! vault kv patch -mount=secret "$path" "$key=@/tmp/value" >/dev/null 2>&1; then
  vault kv put -mount=secret "$path" "$key=@/tmp/value" >/dev/null
fi
echo "Stored secret/$path#$key"
