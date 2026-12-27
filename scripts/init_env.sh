#!/usr/bin/env bash
# Create .env from .env.example, replacing every "change-me" with a random secret.
# Refuses to overwrite an existing .env.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -e .env ]]; then
  echo ".env already exists, leaving it alone." >&2
  exit 1
fi

umask 077   # only the current user may read .env
while IFS= read -r line; do
  if [[ "$line" == *=change-me ]]; then
    echo "${line%change-me}$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  else
    echo "$line"
  fi
done < .env.example > .env
echo "Created .env with random secrets."
