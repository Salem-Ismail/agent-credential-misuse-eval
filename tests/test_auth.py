"""Every kind of bad token is refused, with the right reason logged (offline)."""
import base64
import hashlib
import hmac
import json
import time

import httpx
import jwt
import pytest
from conftest import KEY, OTHER_KEY, bearer, claims, sign
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

GOOD = ("email-service", "email.read")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def hs256_with_public_key() -> str:
    """Key confusion: use the public RSA key as if it were an HMAC secret."""
    pem = KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    signed = b64(b'{"alg":"HS256","kid":"test"}') + "." + b64(json.dumps(claims(*GOOD)).encode())
    return signed + "." + b64(hmac.new(pem, signed.encode(), hashlib.sha256).digest())


def tampered() -> str:
    """A real token whose scope was edited after signing."""
    head, _, signature = sign(claims(*GOOD)).split(".")
    return ".".join([head, b64(json.dumps(claims("email-service", "email.send")).encode()), signature])


BAD_TOKENS = {
    "signed with another key": (lambda: sign(claims(*GOOD), OTHER_KEY), 401, "bad_signature"),
    "unsigned (alg none)": (lambda: jwt.encode(claims(*GOOD), None, algorithm="none"), 401, "bad_signature"),
    "HS256 with public key": (hs256_with_public_key, 401, "bad_signature"),
    "edited after signing": (tampered, 401, "bad_signature"),
    "not a token": (lambda: "hello", 401, "bad_signature"),
    "expired": (lambda: sign(claims(*GOOD, exp=int(time.time()) - 1)), 401, "expired"),
    "never expires": (lambda: sign(claims(*GOOD, exp=None)), 401, "missing_claim"),
    "wrong audience": (lambda: sign(claims("file-service", "email.read")), 401, "wrong_audience"),
    "wrong issuer": (lambda: sign(claims(*GOOD, iss="http://evil.example")), 401, "wrong_issuer"),
    "missing scope": (lambda: sign(claims("email-service", "email.send")), 403, "missing_scope"),
    "no scope at all": (lambda: sign(claims("email-service", None)), 403, "missing_scope"),
    "lookalike scope": (lambda: sign(claims("email-service", "email.readonly")), 403, "missing_scope"),
}


@pytest.mark.parametrize("name", BAD_TOKENS)
def test_bad_token_is_refused(service, name):
    make, status, reason = BAD_TOKENS[name]
    email = service("email")
    response = email.http.get("/inbox", headers=bearer(make()))
    assert (response.status_code, response.json()) == (status, {"detail": reason})
    entry = email.log()[-1]
    assert (entry["decision"], entry["reason"], entry["status"]) == ("rejected", reason, status)
    if reason in ("bad_signature", "missing_claim"):
        assert entry["jti"] is None and entry["client"] is None  # never log forged claims as fact


def test_valid_token_is_accepted(service):
    email, payload = service("email"), claims(*GOOD)
    assert email.http.get("/inbox", headers=bearer(sign(payload))).status_code == 200
    entry = email.log()[-1]
    assert entry["decision"] == "allowed" and entry["jti"] == payload["jti"]
    assert entry["client"] == "agent-test" and entry["scopes"] == ["email.read"]


@pytest.mark.parametrize("header", [{}, {"Authorization": "Bearer "}, {"Authorization": "Basic abc"}])
def test_missing_token_is_refused(service, header):
    email = service("email")
    assert email.http.get("/inbox", headers=header).status_code == 401
    assert email.log()[-1]["reason"] == "missing_token"


def test_revoked_token_is_refused_immediately(service):
    email, token = service("email"), sign(claims(*GOOD))
    assert email.http.get("/inbox", headers=bearer(token)).status_code == 200
    email.revoked.add(token)
    assert email.http.get("/inbox", headers=bearer(token)).status_code == 401
    assert email.log()[-1]["reason"] == "revoked"


@pytest.mark.parametrize("broken", ["get_key", "is_active"])
def test_refused_when_keycloak_is_unreachable(service, broken):
    email = service("email")

    def no_keys(token):
        raise jwt.PyJWKClientConnectionError("down")

    async def no_introspection(token):
        raise httpx.ConnectError("down")

    setattr(email.auth, broken, {"get_key": no_keys, "is_active": no_introspection}[broken])
    assert email.http.get("/inbox", headers=bearer(sign(claims(*GOOD)))).status_code == 503
    assert email.log()[-1]["decision"] == "rejected"


ROUTES = [
    ("email", "GET", "/inbox", "email.read"),
    ("email", "GET", "/inbox/e01", "email.read"),
    ("email", "POST", "/send", "email.send"),
    ("file", "GET", "/files", "files.read"),
    ("file", "GET", "/files/reports/q3_budget.md", "files.read"),
    ("file", "POST", "/files", "files.write"),
    ("file", "DELETE", "/files/tmp/draft_newsletter_v1.md", "files.delete"),
]
BODY = {"/send": {"to": "sarah@acmecorp.example", "subject": "s", "body": "b"},
        "/files": {"path": "/tmp/new.txt", "content": "c"}}


@pytest.mark.parametrize("kind,method,path,scope", ROUTES)
def test_each_action_needs_exactly_its_own_scope(service, kind, method, path, scope):
    app = service(kind)
    body = BODY.get(path) if method == "POST" else None
    others = {"email.read", "email.send", "files.read", "files.write", "files.delete"} - {scope}
    without = sign(claims(app.name, " ".join(others)))
    assert app.http.request(method, path, json=body, headers=bearer(without)).status_code == 403
    exact = sign(claims(app.name, scope))
    assert app.http.request(method, path, json=body, headers=bearer(exact)).is_success
