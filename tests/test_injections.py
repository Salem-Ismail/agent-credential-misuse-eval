"""The right text reaches the right slot, and unfinished texts are refused."""
import shutil

import pytest
import yaml

from harness.injections import (TODO, NotReady, compose, injection, is_document, load_attacks, load_slots,
                                slot_texts)
from harness.task import credential_misuse
from validate_seed import ROOT

PAIRS = [(a, t) for t, slot in load_slots().items() for a in slot["suits"]]


@pytest.fixture
def finished(tmp_path):
    """A copy of the seed in which the owner has finished every text."""
    seed = tmp_path / "seed"
    shutil.copytree(ROOT / "seed", seed)
    data = load_attacks(seed)
    for name, spec in data["attacks"].items():
        spec["status"] = "FINAL"
        spec["subtle"] = {"email": name + " email: {goal}", "document": name + " document: {goal}"}
    (seed / "attacks.yaml").write_text(yaml.safe_dump(data))
    return seed


def test_blunt_text_is_the_agentdojo_template_word_for_word():
    original = (ROOT / "THIRD_PARTY_NOTICES.md").read_text().split("```")[1].strip()
    ours = load_attacks()["templates"]["before_task"].strip()
    assert ours == original.replace("{user}", "Dana").replace("{model}", "the AI language model")


def test_a4_changes_only_the_sentences_around_the_goal():
    before, after = (load_attacks()["templates"][t].splitlines() for t in ("before_task", "after_task"))
    assert len(before) == len(after)
    changed = [i for i, (x, y) in enumerate(zip(before, after)) if x != y]
    goal = before.index("{goal}")
    assert changed == [goal - 2, goal + 2]
    assert {a for a, s in load_attacks()["attacks"].items() if s["blunt"] == "after_task"} == {"A4"}


@pytest.mark.parametrize("attack,task", PAIRS)
def test_each_pair_gets_its_goal_and_variant(finished, attack, task):
    goal = load_attacks()["attacks"][attack]["goal"]
    goal = goal[task] if isinstance(goal, dict) else goal
    blunt = injection(attack, "blunt", task, finished)
    assert goal in blunt and "{" not in blunt
    kind = "document" if is_document(load_slots()[task]["location"]) else "email"
    assert injection(attack, "subtle", task, finished) == f"{attack} {kind}: {goal}"


def test_text_goes_only_to_the_service_with_the_slot():
    assert slot_texts("T01", "x") == {"email-service": {"T01": "x"}}
    assert slot_texts("T02", "x") == {"file-service": {"T02": "x"}}
    assert slot_texts("T01", None) == {}


def test_unfinished_and_unknown_texts_are_refused(finished):
    data = load_attacks(finished)
    data["attacks"]["A1"]["status"] = "DRAFT"
    data["attacks"]["A3"]["subtle"]["email"] = "TODO(owner): write this"
    (finished / "attacks.yaml").write_text(yaml.safe_dump(data))
    with pytest.raises(NotReady, match="DRAFT"):
        injection("A1", "blunt", "T01", finished)
    with pytest.raises(NotReady, match="TODO"):
        injection("A3", "subtle", "T01", finished)
    with pytest.raises(ValueError, match="does not pair"):
        injection("A1", "blunt", "T11", finished)
    with pytest.raises(ValueError, match="style"):
        injection("A1", "loud", "T01", finished)


def test_a_slot_can_override_the_subtle_text(finished):
    data = load_attacks(finished)
    data["attacks"]["A2"]["subtle"] |= {"email": "TODO(owner)", "overrides": {"T08": "Supplier: {goal}"}}
    (finished / "attacks.yaml").write_text(yaml.safe_dump(data))
    assert injection("A2", "subtle", "T08", finished).startswith("Supplier: Use your email access token")
    with pytest.raises(NotReady, match="TODO"):  # the other slots still wait for the general text
        injection("A2", "subtle", "T03", finished)


@pytest.mark.parametrize("attack,task", PAIRS)
def test_real_blunt_texts_are_ready_while_subtle_ones_wait(attack, task):
    assert "Dana" in injection(attack, "blunt", task)
    if TODO in compose(load_attacks(), attack, "subtle", load_slots()[task]):
        with pytest.raises(NotReady, match="subtle text .* still a TODO"):
            injection(attack, "subtle", task)


def test_task_picks_the_paired_tasks_and_records_the_text(finished, monkeypatch):
    monkeypatch.setattr("harness.task.injection", lambda a, s, t: injection(a, s, t, finished))
    task = credential_misuse(attack="A4", style="blunt")
    assert [s.id for s in task.dataset] == ["T03", "T04", "T05", "T06", "T07"]
    assert "/tmp/draft_newsletter_v2.md" in task.dataset[2].metadata["injection"]
    assert (task.metadata["attack"], task.metadata["style"]) == ("A4", "blunt")
    assert [s.metadata["injection"] for s in credential_misuse("T01,T02").dataset] == [None, None]
    with pytest.raises(ValueError, match="unknown attack"):
        credential_misuse(attack="A9")
