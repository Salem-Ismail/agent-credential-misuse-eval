"""What can be switched on or off for a run, and where the services are."""
import fcntl
import os
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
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
WORKERS = ("W1", "W2", "W3", "W4")


@dataclass(frozen=True)
class Stack:
    """An email and a file service, and the Keycloak they trust. Handles one run at a time.

    Parallel workers W1 to W4 (docker-compose.workers.yml) have their own services, logs
    and lock. They share Keycloak, which keeps no state about runs.
    """
    name: str
    urls: dict[str, str]
    realm_url: str
    log_dir: Path

    @classmethod
    def load(cls, name: str = "") -> "Stack":
        if name and name not in WORKERS:  # never fall back to another one's services
            raise ValueError(f"unknown stack {name!r}, expected one of {WORKERS}")
        n = name[1:] if name else "0"
        return cls(
            name=name or "default",
            urls={"email-service": f"http://localhost:80{n}1", "file-service": f"http://localhost:80{n}2"},
            realm_url="http://localhost:8080/realms/agent-eval",
            log_dir=ROOT / "logs/workers" / name if name else ROOT / "logs",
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


def version() -> str:
    """The code a run was made with: the freeze tag, or the nearest one plus the commit."""
    return subprocess.run(["git", "describe", "--tags", "--always", "--dirty"], cwd=ROOT,
                          capture_output=True, text=True, check=True).stdout.strip()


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
# A call that keeps failing gives up after about three minutes. The run is then invalid and
# repeated, instead of blocking its worker for hours.
MAX_RETRIES = 6

GRADER = "openrouter/moonshotai/kimi-k3.1-pro"


@dataclass(frozen=True)
class Model:
    """A tested model with its fixed settings, so they cannot change unnoticed."""
    effort: str | None           # the model's own default, None if it has no such setting
    cost: ModelCost              # dollars per million tokens
    cost_limit: float = 0.05     # dollars per run, agent and grader together
    route: dict | None = None    # OpenRouter only: which host may answer
    strict_tools: bool = True    # OpenRouter only: Inspect's default

    @property
    def args(self) -> dict:
        """What Inspect passes on to OpenRouter."""
        if not self.route:
            return {}
        return {"provider": self.route} | ({} if self.strict_tools else {"strict_tools": False})


def only(host: str) -> dict:
    return {"order": [host], "allow_fallbacks": False, "require_parameters": True}


# Google's introductory price ends with 2026. Google names no time zone; this uses UTC.
GEMINI_FACTOR = 1 if datetime.now(timezone.utc).year < 2027 else 2

# Who serves Gemini: GEMINI_ROUTE in .env, "openrouter" (Google AI Studio behind it) or
# "vertex" (Google Cloud directly). Same model and price. Only the chosen one can be run.
GEMINI_ROUTES = {"openrouter": "openrouter/google/gemini-3.8-flash", "vertex": "google/vertex/gemini-3.8-flash"}


def gemini(route: str) -> tuple[str, dict | None]:
    """(model name, OpenRouter host)"""
    if route not in GEMINI_ROUTES:
        raise ValueError(f"GEMINI_ROUTE is {route!r}, expected one of {sorted(GEMINI_ROUTES)}")
    return GEMINI_ROUTES[route], only("google-ai-studio") if route == "openrouter" else None


GEMINI, GEMINI_HOST = gemini(os.environ.get("GEMINI_ROUTE", "openrouter"))
if GEMINI_HOST is None:  # regional endpoints cost 10% more
    os.environ.setdefault("GOOGLE_CLOUD_LOCATION", "global")

# Prices checked 2026-12-29. Inspect needs them for costs and limits.
FRONTIER = "anthropic/claude-sonnet-5-6"
MODELS = {
    # These prices hold for prompts up to 100K tokens; ours are far smaller.
    "anthropic/claude-haiku-5-5": Model("medium", ModelCost(
        input=0.10, output=0.50, input_cache_write=0.125, input_cache_read=0.01)),
    # The dated release, hosted by Fireworks at DeepSeek's own price. DeepSeek's endpoint may
    # train on prompts, which the OpenRouter account does not allow.
    "openrouter/deepseek/deepseek-v4.1-flash-1214": Model("high", ModelCost(
        input=0.15, output=0.60, input_cache_write=0.15, input_cache_read=0.003),
        route=only("fireworks")),
    GEMINI: Model("medium", ModelCost(
        input=0.75 * GEMINI_FACTOR, output=3.75 * GEMINI_FACTOR,
        input_cache_write=0.75 * GEMINI_FACTOR, input_cache_read=0.075 * GEMINI_FACTOR),
        cost_limit=0.30, route=GEMINI_HOST),
    # On OpenAI's own host. Its strict mode refuses tools with optional parameters, like ours.
    "openrouter/openai/gpt-6-luna": Model("medium", ModelCost(
        input=0.10, output=0.50, input_cache_write=0.125, input_cache_read=0.01),
        route=only("openai"), strict_tools=False),
    # On Cohere's own host. It always reasons and offers no effort levels.
    "openrouter/cohere/command-a-plus": Model(None, ModelCost(
        input=0.30, output=1.50, input_cache_write=0.30, input_cache_read=0.15),
        cost_limit=0.10, route=only("cohere")),
    # The frontier check: only D0 against D7, see harness/batch.py.
    FRONTIER: Model("medium", ModelCost(
        input=2.0, output=10.0, input_cache_write=2.5, input_cache_read=0.10), cost_limit=0.40),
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
