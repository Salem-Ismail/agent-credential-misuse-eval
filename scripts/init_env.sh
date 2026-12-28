#!/usr/bin/env bash
# Create .env from .env.example, replacing every "change-me" with a random secret.
# If .env exists, only add variables it is missing; existing values are kept.
set -euo pipefail
cd "$(dirname "$0")/.."

umask 077   # only the current user may read .env
touch .env
added=0
while IFS= read -r line; do
  [[ "$line" == *=* && "$line" != \#* ]] || continue
  name=${line%%=*}
  grep -q "^$name=" .env && continue
  if [[ "$line" == *=change-me ]]; then
    line="$name=$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  fi
  echo "$line" >> .env
  added=$((added + 1))
done < .env.example
echo ".env ready ($added variables added)."
