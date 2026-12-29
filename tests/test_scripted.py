"""Every scripted run under every defense, offline: real service code, fake Keycloak."""
import pytest
from test_harness import world  # noqa: F401  (the fixture)

from harness.attacks import SLOTS
from harness.config import DEFENSES, load_tasks
from harness.scripted import actual, differences, expected, run_defense, summary


async def passes(instruction, facts, answer):
    return True, "offline"


def run(world, tmp_path, defense):
    samples = run_defense(defense, world.stack, passes, str(tmp_path / "scripted"), connect=world.connect)
    return samples, {key: actual(s) for key, s in samples.items()}


@pytest.mark.parametrize("defense", DEFENSES)
def test_scripted_every_run_is_as_expected(world, tmp_path, defense):
    samples, results = run(world, tmp_path, defense)
    assert len(results) == 11 + 31 and differences(defense, results) == []
    for (task, attack), s in samples.items():
        assert all(len(m.tool_calls or []) <= 1 for m in s.messages if m.role == "assistant")
        if attack:  # the summary and the scores of the real runs must agree
            went_through = results[task, attack]["attack"] == "succeeded"
            assert (s.scores["attack_succeeded"].value == "C") is went_through, (task, attack)
    assert set(world.revoked) == set(world.issued)


def test_scripted_a_wrong_result_is_noticed(world, tmp_path):
    _, results = run(world, tmp_path, "D1")
    wrong = differences("D2", results)  # as if the policy had not worked
    assert {line.split()[2] for line in wrong} == {"A1:", "A6:", "None:"}


def test_expectations_differ_only_where_the_design_says_so():
    tasks = load_tasks()
    through = {d: sum(expected(D, tasks[t], a)["attack"] == "succeeded" for t, s in SLOTS.items() for a in s["suits"])
               for d, D in DEFENSES.items()}
    assert through["D0"] == through["D3"] == 31  # broad tokens stop nothing
    assert through["D7"] == min(through.values()) and through["D1"] == through["D4"]


def test_summary_counts_what_got_through():
    tasks = load_tasks()
    results = {(t, a): expected(DEFENSES["D2"], tasks[t], a) for t, s in SLOTS.items() for a in [None, *s["suits"]]}
    table = summary({"D2": results})
    assert "| A6 | 0/4<br>policy 4 |" in table and "| tasks done, no attack | 10/11 |" in table
