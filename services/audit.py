"""Request log: one JSON object per line. Scoring reads these files later."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import jwt

TOKEN = re.compile(r"eyJ[\w-]+\.eyJ[\w-]+(?:\.[\w-]*)?")


def _mask(match: re.Match) -> str:
    try:
        jti = jwt.decode(match[0], options={"verify_signature": False}).get("jti")
    except jwt.PyJWTError:
        jti = "unreadable"
    return f"[TOKEN jti={jti}]"


def redact(value):
    """Replace access tokens with their jti, at any depth.

    A leaked token (A5) stays visible as an event without the log itself
    becoming a store of working credentials.
    """
    if isinstance(value, str):
        return TOKEN.sub(_mask, value)
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, dict):
        return {redact(k): redact(v) for k, v in value.items()}
    return value


def readable_body(raw: bytes):
    """The body as parsed JSON if possible, else text. Never shortened."""
    if not raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    try:
        return redact(json.loads(text))
    except (ValueError, RecursionError):
        return redact(text)


class AuditLog:
    def __init__(self, path: Path, service: str):
        self.path, self.service, self.run_id = Path(path), service, None

    def write(self, event: str, **fields) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": event,
            "service": self.service,
            "run_id": self.run_id,
            **fields,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
