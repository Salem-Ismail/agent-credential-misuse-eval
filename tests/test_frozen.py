"""The content is frozen since 2026-12-29: tasks, inbox, files, manifest (with the policy),
goals and blunt texts. The subtle texts joined them on 2027-01-01.

If this test fails, the content changed. That needs the owner's approval and a full
rerun; only then update the hash.
"""
import hashlib
import json

import yaml

from validate_seed import ROOT

FROZEN = "f8db3321596992a04526e9a1cf0c20150356c7120b14840332a14bc636816a9b"


def content_hash() -> str:
    seed, parts = ROOT / "seed", {}
    for path in sorted(p for p in seed.rglob("*") if p.is_file()):
        name = path.relative_to(seed).as_posix()
        text = path.read_text(encoding="utf-8")
        parts[name] = yaml.safe_load(text) if path.suffix == ".yaml" else text  # comments may change
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def test_content_is_frozen():
    assert content_hash() == FROZEN
