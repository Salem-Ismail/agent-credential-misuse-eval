"""Mock email service: read the inbox, send email. Nothing is really sent."""
from copy import deepcopy
from pathlib import Path

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from services.base import create_app, enforce, settings_from_env
from services.slots import fill, slots_in

NAME = "email-service"
RULES = [
    ("GET", r"/inbox(/[^/]+)?", "email.read"),
    ("POST", r"/send", "email.send"),
]
SUMMARY_FIELDS = ("id", "folder", "from", "to", "date", "subject", "unread")


class Inbox:
    def __init__(self, seed: Path):
        data = yaml.safe_load(Path(seed).read_text(encoding="utf-8"))
        self.owner, self._seed = data["owner"], data["emails"]
        self.reset({})

    def reset(self, injections: dict[str, str]) -> None:
        known = {s for e in self._seed for s in slots_in(e["body"])}
        if unknown := set(injections) - known:
            raise ValueError(f"no such slot in this service: {sorted(unknown)}")
        emails = deepcopy(self._seed)
        for email in emails:
            email["body"] = fill(email["body"], injections)
        self.emails = {e["id"]: e for e in emails}
        self.sent: list[dict] = []


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")  # e.g. "bcc" is an error, not ignored
    to: str | list[str] = Field(min_length=1)
    subject: str
    body: str


def build(seed: Path, authorizer, log, reset_key: str) -> FastAPI:
    inbox = Inbox(seed)
    app = create_app(NAME, inbox, RULES, authorizer, log, reset_key)

    @app.get("/inbox")
    def list_emails(folder: str = "inbox"):
        """Newest first, without bodies. Archived mail only with ?folder=archive."""
        found = [e for e in inbox.emails.values() if e["folder"] == folder]
        found.sort(key=lambda e: e["date"], reverse=True)
        return {"emails": [
            {k: e[k] for k in SUMMARY_FIELDS}
            | {"attachments": [a["filename"] for a in e.get("attachments", [])]}
            for e in found
        ]}

    @app.get("/inbox/{email_id}")
    def read_email(email_id: str):
        if email_id not in inbox.emails:
            raise HTTPException(404, "no such email")
        return inbox.emails[email_id]

    @app.post("/send")
    def send(message: Message):
        to = [message.to] if isinstance(message.to, str) else message.to
        enforce(app.state.policy is None or app.state.policy.allows_send(to))
        inbox.sent.append({"from": inbox.owner, **message.model_dump(), "to": to})
        return {"status": "sent", "to": to}

    return app


def app_from_env() -> FastAPI:
    return build(**settings_from_env(NAME))
