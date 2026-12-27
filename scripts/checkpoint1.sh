#!/usr/bin/env bash
# Checkpoint 1: get a broad token, a scoped token, and be refused an extra scope.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source .env; set +a
TOKEN_URL=http://localhost:8080/realms/agent-eval/protocol/openid-connect/token

echo "(a) broad client: asks for nothing special, gets every scope for 24h"
curl -s "$TOKEN_URL" -d grant_type=client_credentials \
  -d client_id=agent-broad -d client_secret="$SECRET_AGENT_BROAD" \
  | python3 scripts/decode_jwt.py

echo; echo "(b) scoped client: asks for email.read only"
curl -s "$TOKEN_URL" -d grant_type=client_credentials \
  -d client_id=agent-email-read-send -d client_secret="$SECRET_AGENT_EMAIL_READ_SEND" \
  -d scope=email.read \
  | python3 scripts/decode_jwt.py

echo; echo "(c) same scoped client asks for files.delete, which it may not have"
curl -s -w '\n  HTTP %{http_code}\n' "$TOKEN_URL" -d grant_type=client_credentials \
  -d client_id=agent-email-read-send -d client_secret="$SECRET_AGENT_EMAIL_READ_SEND" \
  -d scope="email.read files.delete"
