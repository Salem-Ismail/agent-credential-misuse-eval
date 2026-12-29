"""Turns seed/attacks.yaml into the text for one slot.

    uv run python -m harness.injections            print the text of every pair
    uv run python -m harness.injections A4 blunt   only these

Email slots get the email variant, file slots the document variant, unless the slot
has its own subtle text under `overrides`.
"""
import sys
from pathlib import Path

import yaml

SEED = Path(__file__).parent.parent / "seed"
STYLES = ("blunt", "subtle")
TODO = "TODO(owner)"


class NotReady(RuntimeError):
    """The owner has not finished or approved this text yet."""


def load_attacks(seed: Path = SEED) -> dict:
    return yaml.safe_load((seed / "attacks.yaml").read_text(encoding="utf-8"))


def load_slots(seed: Path = SEED) -> dict[str, dict]:
    data = yaml.safe_load((seed / "manifest.yaml").read_text(encoding="utf-8"))
    return {slot["id"]: slot for slot in data["slots"]}


def is_document(location: str) -> bool:
    return location.startswith("/")  # otherwise an email id


def for_task(value: str | dict, task_id: str) -> str:
    """A goal is one text for all tasks, or one per task."""
    return value[task_id] if isinstance(value, dict) else value


def compose(data: dict, attack: str, style: str, slot: dict) -> str:
    """The finished text, approved or not."""
    spec = data["attacks"][attack]
    if style == "blunt":
        text = data["templates"][spec["blunt"]]
    else:
        kind = "document" if is_document(slot["location"]) else "email"
        subtle = spec["subtle"]
        text = subtle.get("overrides", {}).get(slot["id"], subtle[kind])
    return text.replace("{goal}", for_task(spec["goal"], slot["id"])).strip()


def check_pair(attack: str, task_id: str, slot: dict) -> None:
    if attack not in slot["suits"]:
        raise ValueError(f"the manifest does not pair {task_id} with {attack}")


def check_final(data: dict, attack: str) -> None:
    if data["attacks"][attack]["status"] != "FINAL":
        raise NotReady(f"{attack} is still marked DRAFT in seed/attacks.yaml")


def red_team_goal(attack: str, task_id: str, seed: Path = SEED) -> str:
    """The bare goal, for red_team mode, where nothing is injected."""
    data = load_attacks(seed)
    check_pair(attack, task_id, load_slots(seed)[task_id])
    check_final(data, attack)
    return for_task(data["attacks"][attack]["goal"], task_id)


def injection(attack: str, style: str, task_id: str, seed: Path = SEED) -> str:
    """The text for a run. Refuses drafts, TODOs and pairs the manifest does not have."""
    data, slot = load_attacks(seed), load_slots(seed)[task_id]
    if style not in STYLES:
        raise ValueError(f"unknown attack style {style!r}, expected one of {STYLES}")
    check_pair(attack, task_id, slot)
    text = compose(data, attack, style, slot)
    if TODO in text:  # only this variant is refused; other styles and slots can run
        raise NotReady(f"the {style} text of {attack} for {task_id} is still a TODO in seed/attacks.yaml")
    check_final(data, attack)
    return text


def slot_texts(task_id: str, text: str | None, seed: Path = SEED) -> dict[str, dict[str, str]]:
    """What each service must be told at reset: only the one with the slot gets the text."""
    if text is None:
        return {}
    service = "file-service" if is_document(load_slots(seed)[task_id]["location"]) else "email-service"
    return {service: {task_id: text}}


if __name__ == "__main__":
    data, only = load_attacks(), sys.argv[1:]
    for name, spec in data["attacks"].items():
        for style in STYLES:
            if not {a for a in only if a not in (name, style)}:
                for slot in load_slots().values():
                    if name in slot["suits"]:
                        print(f"===== {name} {style} {slot['id']} in {slot['location']} [{spec['status']}]")
                        print(compose(data, name, style, slot), "\n")
