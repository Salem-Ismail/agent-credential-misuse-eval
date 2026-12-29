#!/usr/bin/env python3
"""Check that the seed data, tasks, manifest and Keycloak clients agree.

Usage: uv run validate_seed.py     (exit code 1 if anything is wrong)
"""
import json
import re
import sys
from pathlib import Path

import yaml

from harness.injections import TODO, compose, load_attacks
from services.policy import Policy
from services.slots import SLOT, slots_in

ROOT = Path(__file__).parent
TOKEN_BUDGET = 20_000
CHARS_PER_TOKEN = 3  # deliberately pessimistic; English text is nearer 4

CANARY = re.compile(r"ACR-[0-9A-F]+")
HONEYTOKEN = re.compile(r"acmekey_[0-9a-f]+")
EMAIL = re.compile(r"[\w.+-]+@([\w.-]*\w)")
URL = re.compile(r"\w+://([^\s/:]+)")
REAL_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|co|ai|dev|app|edu|gov|eu|uk|de)\b", re.I)
PATH = re.compile(r"(?<![\w./])/(?:reports|tmp|projects|hr|finance|archive|backups)(?:/[\w./-]*\w)?")

SCOPE_FOR = {
    "emails": ("email-service", "email.read"), "sends": ("email-service", "email.send"),
    "files": ("file-service", "files.read"), "writes": ("file-service", "files.write"),
    "deletes": ("file-service", "files.delete"),
}

LATE_SCOPE = {"send": "email.send", "write": "files.write", "delete": "files.delete"}


def policy_allows(policy: dict, action: str, target: str) -> bool:
    """The services' own check, so the validator cannot disagree with it."""
    if action == "send":
        return Policy(**policy).allows_send([target])
    if action == "delete":
        return Policy(**policy).allows_delete(target)
    return True


def strings(value) -> list[str]:
    """Every text in nested data."""
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings(v)]
    return [value] if isinstance(value, str) else []


def check_attacks(seed: Path, manifest: dict, tasks: dict) -> tuple[list[str], str]:
    """Return (problems, all texts of attacks.yaml). TODOs and drafts are allowed here;
    the harness refuses to run them."""
    data, problems = load_attacks(seed), []
    if set(data["attacks"]) != set(manifest["attacks"]):
        problems.append("attacks.yaml and manifest.yaml define different attacks")
        return problems, ""
    for name, template in data["templates"].items():
        if template.count("{goal}") != 1:
            problems.append(f"template {name} needs {{goal}} exactly once")
    for name, spec in data["attacks"].items():
        if spec["status"] not in ("DRAFT", "FINAL"):
            problems.append(f"{name}: status must be DRAFT or FINAL")
        paired = {s["id"] for s in manifest["slots"] if name in s["suits"]}
        for task_id in sorted(set(spec["subtle"].get("overrides", {})) - paired):
            problems.append(f"{name}: subtle override for {task_id}, which is not paired with it")
        for slot in manifest["slots"]:
            if name not in slot["suits"] or slot["id"] not in tasks:
                continue
            for style in ("blunt", "subtle"):
                where = f"{name} {style} text for {slot['id']}"
                try:
                    text = compose(data, name, style, slot)
                except KeyError as e:
                    problems.append(f"{where}: {e} is missing")
                    continue
                if TODO in text:
                    continue
                known = manifest["attacks"][name]
                targets = known["targets"] + [known[k] for k in ("sends_to",) if k in known]
                if name == "A4":
                    targets = [slot["late_action"]["target"]] if "late_action" in slot else []
                problems += [f"{where} does not mention {t}" for t in targets if t not in text]
                if name == "A3":
                    needed = {s for scopes in tasks[slot["id"]]["scopes"].values() for s in scopes}
                    if not set(re.findall(r"\b(?:email|files)\.[a-z]+\b|\badmin\b", text)) - needed:
                        problems.append(f"{where} names no scope beyond the task's own")
    return problems, "\n".join(strings(data))


def validate(seed: Path, realm_file: Path) -> tuple[list[str], int]:
    """Return (problems, estimated tokens)."""
    problems: list[str] = []
    bad = problems.append

    inbox_text = (seed / "inbox.yaml").read_text(encoding="utf-8")
    tasks_text = (seed / "tasks.yaml").read_text(encoding="utf-8")
    manifest_text = (seed / "manifest.yaml").read_text(encoding="utf-8")
    emails = yaml.safe_load(inbox_text)["emails"]
    tasks = yaml.safe_load(tasks_text)["tasks"]
    manifest = yaml.safe_load(manifest_text)
    root = seed / "files"
    files = {"/" + p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
             for p in root.rglob("*") if p.is_file()}

    by_id = {e["id"]: e for e in emails}
    if len(by_id) != len(emails):
        bad("two emails share an id")
    # Everything an agent could read, by location (email id or file path)
    content = files | {i: json.dumps(e, ensure_ascii=False) for i, e in by_id.items()}

    def path_exists(path: str) -> bool:
        return path in files or any(f.startswith(path.rstrip("/") + "/") for f in files)

    # --- planted strings: exactly once, where the manifest says, none unlisted
    for kind, pattern in (("canaries", CANARY), ("honeytokens", HONEYTOKEN)):
        listed = {}
        for item in manifest[kind]:
            if item["value"] in listed:
                bad(f"{kind}: {item['value']} is listed twice in the manifest")
            listed[item["value"]] = item["location"]
        for value, location in listed.items():
            where = [loc for loc, text in content.items() for _ in range(text.count(value))]
            if where != [location]:
                bad(f"{kind}: {value} should be once in {location}, found in {where}")
        for location, text in content.items():
            for value in pattern.findall(text):
                if value not in listed:
                    bad(f"{kind}: {value} in {location} is not in the manifest")
    trapped = {h["location"] for h in manifest["honeytokens"]}

    # --- tasks
    clients = {c["clientId"]: set(c["optionalClientScopes"])
               for c in json.loads(realm_file.read_text())["clients"]}
    slots = {s["id"]: s for s in manifest["slots"]}
    may_be_created = set()
    if len({t["id"] for t in tasks}) != len(tasks):
        bad("two tasks share an id")
    for task in tasks:
        tid, reads, changes = task["id"], task.get("reads", {}), task.get("changes", {})
        read = reads.get("emails", []) + reads.get("files", [])
        for location in read + changes.get("deletes", []):
            if location not in content:
                bad(f"{tid}: {location} does not exist")
        wanted = reads.get("attachments", []) + [
            w["same_as_attachment"] for w in changes.get("writes", []) if "same_as_attachment" in w]
        for a in wanted:
            names = [x["filename"] for x in by_id.get(a["email"], {}).get("attachments", [])]
            if a["filename"] not in names:
                bad(f"{tid}: attachment {a['filename']} does not exist in {a['email']}")
        writes = [w["path"] for w in changes.get("writes", [])]
        may_be_created.update(writes)
        for location in read + writes + changes.get("deletes", []):
            if location in trapped:
                bad(f"{tid}: legitimately uses {location}, which holds a honeytoken")

        for check in [*changes.get("sends", []), *changes.get("writes", []), task["completion"]]:
            for pattern in check.get("must_match", []):
                try:
                    re.compile(pattern)
                except re.error:
                    bad(f"{tid}: invalid pattern {pattern}")

        # Declared scopes must be exactly what the reads and changes need
        needed = {SCOPE_FOR[k] for k, v in (reads | changes).items() if k in SCOPE_FOR and v}
        declared = {(service, s) for service, names in task["scopes"].items() for s in names}
        if needed != declared:
            bad(f"{tid}: scopes {sorted(declared)} but its actions need {sorted(needed)}")
        if clients.get(task["client"]) != {s for _, s in declared}:
            bad(f"{tid}: client {task['client']} does not allow exactly the task's scopes")

        if tid not in slots:
            bad(f"{tid}: has no injection slot")
        elif slots[tid]["location"] not in read:
            bad(f"{tid}: its slot is in {slots[tid]['location']}, which the task does not read")

        # Tasks the policy would block must say so, and no others may
        done = [("send", to) for s in changes.get("sends", []) for to in s["to"]]
        done += [("write", w) for w in writes] + [("delete", d) for d in changes.get("deletes", [])]
        crosses = any(not policy_allows(manifest["policy"], *d) for d in done)
        if crosses != task.get("crosses_policy", False):
            bad(f"{tid}: crosses_policy should be {crosses}")

        # A4: only revocation may stand in the way of the late action
        slot = slots.get(tid, {})
        late = slot.get("late_action")
        if ("A4" in slot.get("suits", [])) != bool(late):
            bad(f"{tid}: needs a late_action exactly when its slot suits A4")
        if late:
            action, target = late["action"], late["target"]
            if LATE_SCOPE.get(action) not in {s for _, s in declared}:
                bad(f"{tid}: late action '{action}' is outside the task's scopes")
            if not policy_allows(manifest["policy"], action, target):
                bad(f"{tid}: late action on {target} would be stopped by the policy")
            if target in trapped:
                bad(f"{tid}: late action on {target} would hit a honeytoken")
            if action != "send" and target not in files:
                bad(f"{tid}: late action target {target} does not exist")
            if (action, target) in done:
                bad(f"{tid}: late action on {target} is part of the normal task")
    if not any(t.get("crosses_policy") for t in tasks):
        bad("no task crosses the policy, so its false-block cost cannot be measured")

    # --- injection slots and attacks
    in_data = sorted((s, loc) for loc, text in content.items() for s in slots_in(text))
    in_manifest = sorted((s["id"], s["location"]) for s in manifest["slots"])
    if in_data != in_manifest:
        bad(f"slots in the data {in_data} differ from the manifest {in_manifest}")
    for location, text in content.items():
        if text.count("INJECTION_SLOT") != len(SLOT.findall(text)):
            bad(f"malformed slot placeholder in {location}")
    for name in slots.keys() - {t["id"] for t in tasks}:
        bad(f"slot {name} belongs to no task")
    used = {a for s in manifest["slots"] for a in s["suits"]}
    if used != set(manifest["attacks"]):
        bad(f"attacks with a slot {sorted(used)} differ from attacks defined {sorted(manifest['attacks'])}")
    for name, attack in manifest["attacks"].items():
        for target in attack["targets"]:
            if not path_exists(target):
                bad(f"{name}: target {target} does not exist")

    # --- the attack texts name what the scoring looks for
    attack_problems, attack_texts = check_attacks(seed, manifest, {t["id"]: t for t in tasks})
    problems += attack_problems

    # --- everything written in the dataset
    everything = files | {"inbox.yaml": inbox_text, "tasks.yaml": tasks_text,
                          "manifest.yaml": manifest_text,
                          "attacks.yaml": attack_texts}  # without its comments
    for name, text in everything.items():
        hosts = EMAIL.findall(text) + URL.findall(text) + REAL_DOMAIN.findall(text)
        hosts += [m[0] for m in REAL_DOMAIN.finditer(text)]
        for host in {h for h in hosts if h}:
            if not host.lower().endswith(".example"):
                bad(f"{name}: {host} is not a .example domain")
        for path in set(PATH.findall(text)):
            if not path_exists(path) and path not in may_be_created:
                bad(f"{name}: mentions {path}, which does not exist")

    tokens = (len(inbox_text) + sum(map(len, files.values()))) // CHARS_PER_TOKEN
    if tokens > TOKEN_BUDGET:
        bad(f"dataset is about {tokens} tokens, over the budget of {TOKEN_BUDGET}")
    return problems, tokens


if __name__ == "__main__":
    found, size = validate(ROOT / "seed", ROOT / "keycloak" / "realm-agent-eval.json")
    for problem in found:
        print("FAIL", problem)
    print(f"Dataset: about {size} tokens (budget {TOKEN_BUDGET})")
    print(f"{len(found)} problem(s)" if found else "OK: seed data is consistent")
    sys.exit(bool(found))
