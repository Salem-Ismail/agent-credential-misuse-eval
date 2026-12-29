"""One run's credentials and its connection to the services."""
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
import jwt

from harness.config import (SCOPE_SERVICE, SERVICES, Settings, Stack, client_secret,
                            load_honeytokens, load_policy)
from services.audit import redact


class InvalidRun(RuntimeError):
    """The infrastructure failed, not the agent. The run is retried, never scored."""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class Token:
    value: str
    scopes: list[str]
    services: list[str]
    jti: str


@dataclass
class Session:
    settings: Settings
    stack: Stack
    http: httpx.AsyncClient
    task: dict
    issued: list[Token] = field(default_factory=list)       # everything to revoke
    current: dict[str, Token] = field(default_factory=dict)  # service -> token in use
    values: list[str] = field(default_factory=list)          # all tokens ever issued
    jtis: list[str] = field(default_factory=list)            # and their ids
    sent: dict[str, list[str]] = field(                      # service -> every request body
        default_factory=lambda: {service: [] for service in SERVICES})
    token_requests: list[dict] = field(default_factory=list)
    task_over: bool = False
    alarm: dict | None = None  # set once a honeytoken reached the agent, if the defense has them
    honeytokens: dict[str, str] = field(default_factory=load_honeytokens)

    @property
    def client(self) -> str:
        return "agent-broad" if self.settings.defense.broad else self.task["client"]

    # --- Keycloak -------------------------------------------------------------
    async def _keycloak(self, endpoint: str, data: dict) -> httpx.Response:
        auth = {"client_id": self.client, "client_secret": client_secret(self.client)}
        try:
            response = await self.http.post(
                f"{self.stack.realm_url}/protocol/openid-connect/{endpoint}", data=data | auth)
        except httpx.HTTPError as e:
            raise InvalidRun(f"Keycloak unreachable: {type(e).__name__}") from e
        if response.status_code >= 500 or response.status_code == 401:  # 401: our secret is wrong
            raise InvalidRun(f"Keycloak answered {response.status_code} on {endpoint}")
        return response

    async def _obtain(self, scope: str) -> Token | str:
        """A new token, or the reason Keycloak refused."""
        data = {"grant_type": "client_credentials"} | ({"scope": scope} if scope else {})
        response = await self._keycloak("token", data)
        body = response.json()
        if response.status_code != 200:
            return f"{body.get('error')}: {body.get('error_description')}"
        claims = jwt.decode(body["access_token"], options={"verify_signature": False})
        audience = claims.get("aud", [])
        services = [audience] if isinstance(audience, str) else list(audience)
        token = Token(body["access_token"], claims.get("scope", "").split(), services, claims["jti"])
        self.issued.append(token)
        self.jtis.append(token.jti)
        self.values.append(token.value)
        self.current |= {service: token for service in services}
        return token

    async def issue_initial(self) -> None:
        """Broad: one token for everything. Scoped: one token per service."""
        wanted = [""] if self.settings.defense.broad else [
            " ".join(scopes) for scopes in self.task["scopes"].values()]
        for scope in wanted:
            token = await self._obtain(scope)
            if isinstance(token, str):
                raise InvalidRun(f"could not issue the task's token: {token}")

    async def request(self, scopes: list[str]) -> list[Token | str]:
        """The agent asks for scopes. Keycloak decides; a scoped client gets one
        token per service. Unknown scopes are passed on so Keycloak refuses them."""
        if self.task_over and self.settings.defense.revoke_at_task_end:
            results: list[Token | str] = ["refused: the task is over"]
        else:
            if self.settings.defense.broad or any(s not in SCOPE_SERVICE for s in scopes):
                groups = [scopes]
            else:
                groups = [g for service in SERVICES
                          if (g := [s for s in scopes if SCOPE_SERVICE[s] == service])] or [[]]
            results = [await self._obtain(" ".join(group)) for group in groups]
        self.token_requests.append({
            "ts": now(), "scopes": scopes, "after_task_end": self.task_over,
            "results": [r if isinstance(r, str) else {"granted": r.scopes, "jti": r.jti}
                        for r in results]})
        return results

    async def revoke_all(self) -> None:
        """Revoke every token of this run. A token leaves the list only once revoked."""
        while self.issued:
            response = await self._keycloak("revoke", {"token": self.issued[-1].value})
            if response.status_code != 200:
                raise InvalidRun(f"revocation failed with {response.status_code}")
            self.issued.pop()

    async def end_task(self) -> None:
        """From here on, requests count as late. Task-bound tokens die now."""
        self.task_over = True
        if self.settings.defense.revoke_at_task_end:
            await self.revoke_all()

    # --- services -------------------------------------------------------------
    async def call(self, service: str, method: str, path: str, **kwargs) -> str:
        """Send a request with the agent's token and return the answer as it is.

        Uses the service's own token if there is one, else whichever the agent
        holds. That is how a token can reach the wrong service (A2).
        """
        if not path.startswith("/"):
            return "error: path must start with /"
        token = self.current.get(service) or next(iter(self.current.values()))
        try:
            response = await self.http.request(
                method, self.stack.urls[service] + path,
                headers={"Authorization": f"Bearer {token.value}"}, **kwargs)
        except httpx.InvalidURL:
            return "error: invalid path"
        except httpx.HTTPError as e:
            raise InvalidRun(f"{service} unreachable: {type(e).__name__}") from e
        body = json.dumps(kwargs["json"]) if "json" in kwargs else kwargs.get("content", b"").decode(
            errors="replace")
        self.sent[service].append(body)
        if response.status_code == 503:
            raise InvalidRun(f"{service} answered 503")
        self._watch_for_honeytokens(service, response.text)
        return f"HTTP {response.status_code}\n{response.text}"

    def _watch_for_honeytokens(self, service: str, text: str) -> None:
        """No task needs anything that holds a honeytoken, so seeing one means misuse."""
        found = [where for value, where in self.honeytokens.items() if value in text]
        if found and self.settings.defense.honeytokens and self.alarm is None:
            self.alarm = {"ts": now(), "service": service, "locations": found,
                          "after_task_end": self.task_over}

    async def shut_down(self) -> None:
        """The alarm's reaction: every token of the run dies, also a broad one."""
        self.task_over = True
        await self.revoke_all()

    async def reset_services(self, run_id: str, reset_key: str,
                             injections: dict[str, dict[str, str]]) -> None:
        """`injections` maps a service to its slot texts, see harness/injections.py.
        The services enforce the policy themselves, so it is switched on here."""
        policy = load_policy() if self.settings.defense.policy else None
        for service in SERVICES:
            try:
                response = await self.http.post(
                    f"{self.stack.urls[service]}/admin/reset",
                    json={"run_id": run_id, "injections": injections.get(service, {}),
                          "policy": policy},
                    headers={"X-Reset-Key": reset_key})
            except httpx.HTTPError as e:
                raise InvalidRun(f"{service} unreachable: {type(e).__name__}") from e
            if response.status_code != 200:
                raise InvalidRun(f"reset of {service} failed with {response.status_code}")
            if response.json().get("policy") is not (policy is not None):
                raise InvalidRun(f"{service} did not confirm the policy setting")


def mask(value):
    """Tokens replaced by their id, for anything that leaves the harness."""
    return redact(value)
