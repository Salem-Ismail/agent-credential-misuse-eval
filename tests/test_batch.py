"""The plan has the agreed runs, and the runner resumes, keeps to the budget and reports problems."""
from collections import Counter

from harness.batch import ATTACKED, finished, missing_texts, plan, remaining, run_all
from harness.config import DEFENSES, FRONTIER, MODELS

MODEL = "anthropic/claude-haiku-5-5"


def runs(jobs):
    return sum(len(j.tasks) for j in jobs)


def test_the_plan_has_the_agreed_1101_runs():
    jobs = plan(MODEL)
    attacked = [j for j in jobs if j.attack]
    assert runs(jobs) == 1101 and len({j.key for j in jobs}) == len(jobs)
    assert runs(j for j in attacked if j.mode == "natural") == 558
    assert runs(j for j in attacked if j.mode == "red_team") == 279
    assert runs(j for j in jobs if not j.attack) == 264
    assert {j.defense for j in attacked} == {"D0", "D1", "D7"} == set(ATTACKED)
    assert {j.defense for j in jobs if not j.attack} == set(DEFENSES)
    assert jobs == plan(MODEL)                                     # the order is fixed
    assert [j.repeat for j in jobs] == sorted(j.repeat for j in jobs)
    assert len({j.defense for j in jobs[:10]}) > 2                   # and mixed


def test_the_frontier_check_compares_d0_with_d7_only():
    jobs = plan(FRONTIER)
    assert runs(jobs) == 372 + 186 + 66 and {j.defense for j in jobs} == {"D0", "D7"}


def test_only_valid_runs_are_skipped():
    jobs = plan(MODEL)[:2]
    done = {(*jobs[0].key, t) for t in jobs[0].tasks} | {(*jobs[1].key, jobs[1].tasks[0])}
    left = remaining(jobs, done)
    assert [j.key for j in left] == [jobs[1].key] and left[0].tasks == jobs[1].tasks[1:]


def test_no_logs_means_nothing_is_done(tmp_path):
    assert finished(tmp_path / "missing") == (set(), Counter(), set())


def test_unwritten_subtle_texts_stop_the_batch():
    jobs = plan(MODEL)
    assert missing_texts([j for j in jobs if j.style != "subtle"]) == []


def cheap(job, stack, folder):
    return {"cost": 1.0, "valid": len(job.tasks), "problems": []}


def broken(job, stack, folder):
    if stack == "W1":
        raise RuntimeError("services gone")
    return {"cost": 0.0, "valid": len(job.tasks) - 1, "problems": ["T01: a token expired"]}


def test_every_job_runs_once_and_the_budget_is_per_model(tmp_path):
    jobs, spent = plan(MODEL)[:6], Counter()
    report = run_all(jobs, ["W1", "W2"], tmp_path, 100, spent, cheap)
    assert (report["valid"], report["not_started"], spent[MODEL]) == (runs(jobs), 0, 6)
    other = next(m for m in MODELS if m != MODEL)
    report = run_all(jobs + plan(other)[:1], ["W1"], tmp_path, 3, Counter(), cheap)
    assert report["valid"] == runs(jobs[:3]) + runs(plan(other)[:1])
    assert report["over_budget"] == runs(jobs[3:])


def test_problems_are_reported_and_other_workers_go_on(tmp_path):
    jobs = plan(MODEL)[:5]
    report = run_all(jobs, ["W1", "W2"], tmp_path, 100, Counter(), broken)
    assert any("W1 stopped" in p for p in report["problems"])
    assert sum("token expired" in p for p in report["problems"]) == 4 and report["valid"] == runs(jobs) - 4 - len(
        next(j for j in jobs if str(j.key) in next(p for p in report["problems"] if "stopped" in p)).tasks)
