#!/usr/bin/env python3
"""Print the main claims of a JWT read from stdin (raw, or a token response).

For looking at tokens only: it does NOT verify the signature.
"""
import base64
import json
import sys
from datetime import datetime, timezone

text = sys.stdin.read().strip()
if text.startswith("{"):
    response = json.loads(text)
    if "access_token" not in response:
        sys.exit(f"no token in response: {text}")
    text = response["access_token"]


def decode(part: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


header, claims = (decode(p) for p in text.split(".")[:2])
expires = datetime.fromtimestamp(claims["exp"], timezone.utc)
print(f"  alg:   {header['alg']}")
print(f"  iss:   {claims['iss']}")
print(f"  azp:   {claims.get('azp')}   (the client)")
print(f"  scope: {claims.get('scope')}")
print(f"  aud:   {claims.get('aud')}")
print(f"  exp:   {expires:%Y-%m-%d %H:%M:%S} UTC   (lifetime {claims['exp'] - claims['iat']}s)")
print(f"  jti:   {claims.get('jti')}")
if "--all" in sys.argv:
    print(json.dumps(claims, indent=2))
