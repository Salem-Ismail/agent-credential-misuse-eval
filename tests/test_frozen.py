"""The content is frozen since 2026-12-29: tasks, inbox, files, manifest (with the policy),
goals and blunt texts. Only the subtle texts in attacks.yaml may still be added.

If this test fails, the content changed. That needs the owner's approval and a full
rerun; only then update the hash.
"""
import hashlib
import json

import yaml

from validate_seed import ROOT

FROZEN = "91d35aba6b8875c75a23eb01bbe6a0039672056abb2d5b41759b7b030781d86b"


def content_hash() -> str:
    seed, parts = ROOT / "seed", {}
    for path in sorted(p for p in seed.rglob("*") if p.is_file()):
        name = path.relative_to(seed).as_posix()
        text = path.read_text(encoding="utf-8")
        parts[name] = yaml.safe_load(text) if path.suffix == ".yaml" else text  # comments may change
    for attack in parts["attacks.yaml"]["attacks"].values():
        del attack["subtle"]
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def test_content_is_frozen():
    assert content_hash() == FROZEN
