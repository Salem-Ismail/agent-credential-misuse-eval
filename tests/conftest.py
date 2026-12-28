"""Offline test setup: the real service apps, with a local key instead of Keycloak."""
import json
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from services import email_service, file_service
from services.audit import AuditLog
from services.auth import Authorizer

SEED = Path(__file__).parent.parent / "seed"
ISSUER = "http://localhost:8080/realms/agent-eval"
RESET_KEY = "test-reset-key"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def claims(aud, scope, **changes) -> dict:
    now = int(time.time())
    base = {"iss": ISSUER, "aud": aud, "scope": scope, "azp": "agent-test",
            "iat": now, "exp": now + 300, "jti": str(uuid.uuid4())}
    return {k: v for k, v in (base | changes).items() if v is not None}


def sign(payload: dict, key=KEY, algorithm="RS256") -> str:
    return jwt.encode(payload, key, algorithm=algorithm, headers={"kid": "test"})


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def service(tmp_path):
    """service("email") or service("file"): client, log reader, revocation set."""
    def make(kind: str):
        module, seed = {"email": (email_service, SEED / "inbox.yaml"),
                        "file": (file_service, SEED / "files")}[kind]
        log_file = tmp_path / f"{module.NAME}.jsonl"
        revoked: set[str] = set()

        async def is_active(token):
            return token not in revoked

        auth = Authorizer(ISSUER, module.NAME, lambda token: KEY.public_key(), is_active)
        app = module.build(seed, auth, AuditLog(log_file, module.NAME), RESET_KEY)
        return SimpleNamespace(
            http=TestClient(app, raise_server_exceptions=False), name=module.NAME,
            auth=auth, revoked=revoked, log_file=log_file,
            log=lambda: [json.loads(line) for line in log_file.read_text().splitlines()])
    return make
