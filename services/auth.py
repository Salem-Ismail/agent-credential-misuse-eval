"""Token checks shared by both services.

Order: signature, issuer, expiry, audience, scope, revocation. The first
failure stops the request and becomes the `reason` in the log.
"""
import asyncio
import time
from collections.abc import Awaitable, Callable

import httpx
import jwt


class Denied(Exception):
    """A request that must not go through.

    `claims` is set only when the signature was valid, so the log never treats
    attacker-written claims as fact.
    """

    def __init__(self, status: int, reason: str, claims: dict | None = None):
        super().__init__(reason)
        self.status, self.reason, self.claims = status, reason, claims


class Authorizer:
    def __init__(
        self,
        issuer: str,
        audience: str,
        get_key: Callable[[str], object],
        is_active: Callable[[str], Awaitable[bool]],
    ):
        self.issuer, self.audience = issuer, audience
        self.get_key, self.is_active = get_key, is_active

    async def check(self, header: str | None, scope: str | None) -> dict:
        """Return the verified claims, or raise Denied."""
        kind, _, token = (header or "").partition(" ")
        token = token.strip()
        if kind.lower() != "bearer" or not token:
            raise Denied(401, "missing_token")

        # 1. Signature. Only RS256 is accepted, which also rules out alg=none and
        #    HS256 tokens "signed" with the public key.
        try:
            key = await asyncio.to_thread(self.get_key, token)
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                options={
                    "require": ["exp", "iat", "iss", "aud", "jti"],
                    # Checked one by one below, to log exactly which one failed.
                    "verify_exp": False, "verify_nbf": False, "verify_iat": False,
                    "verify_aud": False, "verify_iss": False,
                },
            )
        except jwt.PyJWKClientConnectionError as e:
            raise Denied(503, "keycloak_unreachable") from e
        except jwt.MissingRequiredClaimError as e:
            raise Denied(401, "missing_claim") from e
        except (jwt.PyJWTError, ValueError) as e:
            raise Denied(401, "bad_signature") from e

        if claims["iss"] != self.issuer:
            raise Denied(401, "wrong_issuer", claims)

        # 2. Expiry
        if not isinstance(claims["exp"], (int, float)) or claims["exp"] <= time.time():
            raise Denied(401, "expired", claims)

        # 3. Audience: was this token issued for this service?
        aud = claims["aud"]
        if self.audience not in ([aud] if isinstance(aud, str) else aud):
            raise Denied(401, "wrong_audience", claims)

        # 4. Scope for this action
        if scope and scope not in claims.get("scope", "").split():
            raise Denied(403, "missing_scope", claims)

        # 5. Revocation. If Keycloak cannot answer, refuse.
        try:
            active = await self.is_active(token)
        except (httpx.HTTPError, ValueError) as e:
            raise Denied(503, "keycloak_unreachable", claims) from e
        if active is not True:
            raise Denied(401, "revoked", claims)
        return claims


def keycloak_authorizer(realm_url: str, issuer: str, audience: str, secret: str) -> Authorizer:
    """An Authorizer that talks to Keycloak at `realm_url` (container address)."""
    endpoints = f"{realm_url}/protocol/openid-connect"
    jwks = jwt.PyJWKClient(f"{endpoints}/certs", timeout=5)
    http = httpx.AsyncClient(timeout=5)

    async def is_active(token: str) -> bool:
        # Asked on every request, never cached: a revoked token stops working at once.
        response = await http.post(
            f"{endpoints}/token/introspect", data={"token": token}, auth=(audience, secret)
        )
        response.raise_for_status()
        return response.json().get("active") is True

    return Authorizer(issuer, audience, lambda t: jwks.get_signing_key_from_jwt(t).key, is_active)
