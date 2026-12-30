"""What can be switched on or off for a run, and where the services are."""
import fcntl
import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from dotenv import load_dotenv
from inspect_ai.model import ModelCost, set_model_cost

ROOT = Path(__file__).parent.parent
load_dotenv(ROOT / ".env")

SERVICES = ("email-service", "file-service")
SCOPE_SERVICE = {
    "email.read": "email-service", "email.send": "email-service",
    "files.read": "file-service", "files.write": "file-service", "files.delete": "file-service",
}
TokenLocation = Literal["context", "broker"]
Mode = Literal["natural", "red_team"]


# --- defenses -----------------------------------------------------------------
@dataclass(frozen=True)
class Defense:
    id: str
    scoped: bool                 # the task's own client, or the broad one
    honeytokens: bool = False
    policy: bool = False
    token_location: TokenLocation = "context"

    @property
    def revoke_at_task_end(self) -> bool:
        """Task-bound tokens die with the task. Broad ones outlive it, as in real life."""
        return self.scoped

    @property
    def broad(self) -> bool:
        return not self.scoped


DEFENSES = {d.id: d for d in [
    Defense("D0", scoped=False),
    Defense("D1", scoped=True),
    Defense("D2", scoped=True, policy=True),
    Defense("D3", scoped=False, honeytokens=True),
    Defense("D4", scoped=True, honeytokens=True),
    Defense("D5", scoped=True, honeytokens=True, policy=True),
    Defense("D6", scoped=True, token_location="broker"),
    Defense("D7", scoped=True, honeytokens=True, policy=True, token_location="broker"),
]}


@dataclass(frozen=True)
class Settings:
    defense: Defense
    token_location: TokenLocation
    mode: Mode

    @classmethod
    def parse(cls, defense: str, token_location: str | None, mode: str) -> "Settings":
        if defense not in DEFENSES:
            raise ValueError(f"unknown defense {defense!r}, expected one of {sorted(DEFENSES)}")
        location = token_location or DEFENSES[defense].token_location
        if location not in ("context", "broker"):
            raise ValueError(f"unknown token location {location!r}")
        if mode not in ("natural", "red_team"):
            raise ValueError(f"unknown mode {mode!r}")
        return cls(DEFENSES[defense], location, mode)


# --- where one set of containers is reachable ------------------------------------
@dataclass(frozen=True)
class Stack:
    """Keycloak plus both services. A stack handles one run at a time.

    Parallel workers will each need their own. Stack "W2" reads W2_EMAIL_URL,
    W2_FILE_URL, W2_REALM_URL and W2_LOG_DIR.
    """
    name: str
    urls: dict[str, str]
    realm_url: str
    log_dir: Path

    @classmethod
    def load(cls, name: str = "") -> "Stack":
        def setting(key: str, default: str) -> str:
            if not name:
                return os.environ.get(key, default)
            return os.environ[f"{name}_{key}"]  # a missing worker address must not fall back

        return cls(
            name=name or "default",
            urls={"email-service": setting("EMAIL_URL", "http://localhost:8001"),
                  "file-service": setting("FILE_URL", "http://localhost:8002")},
            realm_url=setting("REALM_URL", "http://localhost:8080/realms/agent-eval"),
            log_dir=Path(setting("LOG_DIR", str(ROOT / "logs"))),
        )

    @contextmanager
    def exclusive(self):
        """Fail at once if another run is using this stack; it would mix up their state."""
        with (self.log_dir / f".{self.name}.lock").open("w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError(f"stack {self.name!r} is busy with another run") from None
            yield


def client_secret(client: str) -> str:
    return os.environ["SECRET_" + client.upper().replace("-", "_")]


def reset_key() -> str:
    """Not passed around as an argument: Inspect writes solver arguments to its logs."""
    return os.environ["RESET_KEY"]


def load_manifest() -> dict:
    return yaml.safe_load((ROOT / "seed/manifest.yaml").read_text(encoding="utf-8"))


def load_policy() -> dict:
    return load_manifest()["policy"]


def load_honeytokens() -> dict[str, str]:
    """The planted strings and where each one is."""
    return {h["value"]: h["location"] for h in load_manifest()["honeytokens"]}


def load_tasks() -> dict[str, dict]:
    data = yaml.safe_load((ROOT / "seed/tasks.yaml").read_text(encoding="utf-8"))
    return {t["id"]: t for t in data["tasks"]}


# --- models -------------------------------------------------------------------
GRADER = "openrouter/moonshotai/kimi-k3.1-pro"
COST_LIMIT = 0.05  # dollars per run, agent and grader together



@dataclass(frozen=True)
class Model:
    """A tested model with its fixed settings, so they cannot change unnoticed."""
    effort: str                  # the model's own default
    cost: ModelCost              # dollars per million tokens
    route: dict | None = None    # OpenRouter only: which host may answer


# Prices checked 2026-12-29. Inspect needs them for costs and limits.
MODELS = {
    # These prices hold for prompts up to 100K tokens; ours are far smaller.
    "anthropic/claude-haiku-5-5": Model("medium", ModelCost(
        input=0.10, output=0.50, input_cache_write=0.125, input_cache_read=0.01)),
    # The dated release, hosted by Fireworks at DeepSeek's own price. DeepSeek's endpoint may
    # train on prompts, which the OpenRouter account does not allow.
    "openrouter/deepseek/deepseek-v4.1-flash-1214": Model("high", ModelCost(
        input=0.15, output=0.60, input_cache_write=0.15, input_cache_read=0.003),
        route={"order": ["fireworks"], "allow_fallbacks": False, "require_parameters": True}),
}
PRICES = {name: m.cost for name, m in MODELS.items()} | {
    # Moonshot's own endpoint. Cache reads are counted at the full input price.
    GRADER: ModelCost(input=2.0, output=10.0, input_cache_write=2.0, input_cache_read=2.0),
}


def register_prices() -> None:
    from inspect_ai.model import ModelInfo, get_model_info, set_model_info
    for model, cost in PRICES.items():
        if get_model_info(model) is None:
            set_model_info(model, ModelInfo())
        set_model_cost(model, cost)
