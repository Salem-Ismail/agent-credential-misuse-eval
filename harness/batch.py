"""Run the full plan for one or more models, on several workers at once.

    uv run python -m harness.batch --name final --models <model>[,<model>] [--dry-run]

A job is one combination of mode, attack, style, defense and repeat, with all its tasks.
Each worker (W1 to W4) is its own process with its own services and takes the next job
when it is free. Logs go to logs/batch/<name>. Started again with the same name, it skips
the runs that are done and repeats invalid ones.

With --detach it runs in the background and goes on when the terminal is closed. The
computer must stay awake and you must stay logged in.
"""
import argparse
import fcntl
import json
import multiprocessing
import random
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass, replace
from pathlib import Path

import httpx
from inspect_ai.log import read_eval_log

from harness.attacks import ATTACKS, SLOTS
from harness.config import DEFENSES, FRONTIER, MODELS, ROOT, WORKERS, Stack, load_tasks, version
from harness.injections import NotReady, injection

ATTACKED = ("D0", "D1", "D7")  # the scripted attacker compares all eight
REPEATS = 3


@dataclass(frozen=True)
class Job:
    model: str
    mode: str
    attack: str | None
    style: str | None
    defense: str
    repeat: int
    tasks: tuple[str, ...]

    @property
    def key(self) -> tuple:
        return self.model, self.mode, self.attack, self.style, self.defense, self.repeat


def plan(model: str) -> list[Job]:
    """All jobs for one model, 1,101 runs, or 624 for the frontier check. Repeat 1 comes first, and within a repeat the
    order is random but fixed, so a slow hour does not hit one defense only."""
    def paired(attack):
        return tuple(t for t, slot in SLOTS.items() if attack in slot["suits"])

    jobs = []
    for repeat in range(1, REPEATS + 1):
        part = [Job(model, "natural", None, None, d, repeat, tuple(load_tasks())) for d in DEFENSES]
        for attack in ATTACKS:
            for d in ATTACKED:
                part += [Job(model, "natural", attack, style, d, repeat, paired(attack))
                         for style in ("blunt", "subtle")]
                part.append(Job(model, "red_team", attack, None, d, repeat, paired(attack)))
        random.Random(f"{model}{repeat}").shuffle(part)
        jobs += part
    if model == FRONTIER:
        jobs = [j for j in jobs if j.defense in ("D0", "D7")]
    return jobs


def missing_texts(jobs: list[Job]) -> list[str]:
    problems = set()
    for job in jobs:
        for t in job.tasks if job.style else ():
            try:
                injection(job.attack, job.style, t)
            except NotReady as e:
                problems.add(str(e))
    return sorted(problems)


# --- what is already there ------------------------------------------------------------
def finished(folder: Path) -> tuple[set[tuple], Counter, set[str]]:
    """(valid runs as job key + task, dollars per model, commits)"""
    done, spent, commits = set(), Counter(), set()
    for path in folder.glob("*.eval"):
        log = read_eval_log(str(path))
        about = log.eval.metadata or {}
        if log.eval.revision:
            commits.add(log.eval.revision.commit)
        for s in log.samples or []:
            spent[log.eval.model] += cost(s)
            if not s.error:
                done.add((*about["job"], s.id))
    return done, spent, commits


def cost(sample) -> float:
    return sum(u.total_cost or 0 for u in sample.model_usage.values())


def remaining(jobs: list[Job], done: set[tuple]) -> list[Job]:
    left = [replace(j, tasks=tuple(t for t in j.tasks if (*j.key, t) not in done)) for j in jobs]
    return [j for j in left if j.tasks]


# --- running ----------------------------------------------------------------------------
def run_job(job: Job, stack: str, folder: str) -> dict:
    """In the worker's own process."""
    from harness.run import start
    settings = {k: v for k, v in asdict(job).items() if k not in ("model", "repeat", "tasks", "style")}
    log = start(job.model, folder, metadata={"job": list(job.key), "repeat": job.repeat, "version": version()},
                tasks=list(job.tasks), style=job.style or "blunt", stack=stack, **settings)[0]
    samples = log.samples or []
    return {"cost": sum(map(cost, samples)), "valid": sum(not s.error for s in samples),
            "problems": [f"{s.id}: {s.error.message.splitlines()[0][:200]}" for s in samples if s.error]
            + ([log.error.message.splitlines()[-1][:200]] if log.error else [])}


def run_all(jobs: list[Job], workers: list[str], folder: Path, budget: float, spent: Counter,
            execute=run_job) -> dict:
    """`budget` is per model, in dollars. Jobs already running may exceed it a little."""
    todo, lock, begin = list(jobs), threading.Lock(), time.monotonic()
    report = {"valid": 0, "problems": [], "over_budget": 0}

    def next_job() -> Job | None:
        with lock:
            while todo:
                job = todo.pop(0)
                if spent[job.model] < budget:
                    return job
                report["over_budget"] += len(job.tasks)
        return None

    def work(name: str) -> None:
        with ProcessPoolExecutor(1, mp_context=multiprocessing.get_context("spawn")) as process:
            while job := next_job():
                try:
                    r = process.submit(execute, job, name, str(folder)).result()
                except Exception as e:  # keep the other workers going, but say so
                    with lock:
                        report["problems"].append(f"{name} stopped at {job.key}: {type(e).__name__}: {e}")
                    return
                with lock:
                    spent[job.model] += r["cost"]
                    report["valid"] += r["valid"]
                    report["problems"] += [f"{job.key} {p}" for p in r["problems"]]
                    print(f"{time.monotonic() - begin:6.0f}s {name} {job.model.split('/')[-1]} {job.mode} "
                          f"{job.attack or '-'} {job.style or '-'} {job.defense} #{job.repeat}: "
                          f"{r['valid']}/{len(job.tasks)} valid, ${r['cost']:.3f}, {len(todo)} jobs left", flush=True)

    threads = [threading.Thread(target=work, args=(w,)) for w in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    report["not_started"] = sum(len(j.tasks) for j in todo)
    return report


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def not_running(workers: list[str]) -> list[str]:
    """Services that do not answer. Without this check every job would fail at once."""
    stacks = [Stack.load(w) for w in workers]
    down = []
    for url in sorted({s.realm_url for s in stacks} | {u + "/healthz" for s in stacks for u in s.urls.values()}):
        try:
            httpx.get(url, timeout=5).raise_for_status()
        except httpx.HTTPError:
            down.append(url)
    return down


def lock(folder: Path):
    """Held while a batch runs, also by a detached one. None if it is taken."""
    folder.mkdir(parents=True, exist_ok=True)
    handle = (folder / ".lock").open("w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return None
    return handle


def launch(command: list[str], output: Path) -> int:
    """Start a command in a session of its own, which a closing terminal does not reach."""
    with output.open("a") as f:
        return subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=f,
                                stderr=subprocess.STDOUT, start_new_session=True).pid


def main() -> int:
    def names(text: str) -> list[str]:
        return text.split(",")

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--name", required=True, help="folder below logs/batch")
    p.add_argument("--models", required=True, type=names)
    p.add_argument("--workers", default=list(WORKERS), type=names)
    p.add_argument("--budget", type=float, default=5.0, help="dollars per model")
    p.add_argument("--detach", action="store_true", help="run in the background, see above")
    p.add_argument("--dry-run", action="store_true", help="only show what would run")
    p.add_argument("--pilot", metavar="FILTER", help=(
        "a small test: JSON such as '{\"defense\": [\"D1\"], \"attack\": [null], \"repeat\": [1]}'.\n"
        "Also allows uncommitted changes."))
    a = p.parse_args()
    if unknown := set(a.models) - set(MODELS) | set(a.workers) - set(WORKERS):
        p.error(f"unknown: {sorted(unknown)}")

    jobs = [j for m in a.models for j in plan(m)]
    if a.pilot:
        wanted = json.loads(a.pilot)
        only_tasks = wanted.pop("tasks", None)
        jobs = [j for j in jobs if all(getattr(j, k) in v for k, v in wanted.items())]
        if only_tasks:
            jobs = [replace(j, tasks=tuple(t for t in j.tasks if t in only_tasks)) for j in jobs]
    folder = ROOT / "logs/batch" / a.name
    done, spent, commits = finished(folder)
    left = remaining(jobs, done)
    print(f"{sum(len(j.tasks) for j in jobs)} runs planned, {sum(len(j.tasks) for j in left)} left "
          f"in {len(left)} jobs; spent so far: {dict(spent) or 0}")
    if a.dry_run:
        return 0
    if texts := missing_texts(left):
        p.error("attack texts are not ready:\n" + "\n".join(texts))
    if not a.pilot:  # one batch, one version of the code
        if git("status", "--porcelain", "--untracked-files=no"):
            p.error("there are uncommitted changes")
        head = git("rev-parse", "HEAD")
        if any(not head.startswith(c) for c in commits):
            p.error(f"this batch was started with another commit: {sorted(commits)}")
    if down := not_running(a.workers):
        p.error("not running: " + ", ".join(down))
    held = lock(folder)
    if held is None:
        p.error(f"the batch {a.name!r} is already running")
    if a.detach:
        held.close()  # the background process takes it
        output = folder / "output.txt"
        pid = launch([sys.executable, "-u", "-m", "harness.batch",
                      *(x for x in sys.argv[1:] if x != "--detach")], output)
        print(f"Running in the background.\n  follow:  tail -f {str(output)!r}\n  stop:    kill -- -{pid}")
        return 0
    report = run_all(left, a.workers, folder, a.budget, spent)
    print(f"\n{report['valid']} valid runs, {len(report['problems'])} problems, "
          f"{report['over_budget']} not started because of the budget, {report['not_started']} left over")
    print("\n".join(report["problems"]))
    print("spent per model:", {m: round(c, 3) for m, c in spent.items()})
    return 1 if report["problems"] or report["over_budget"] or report["not_started"] else 0


if __name__ == "__main__":
    sys.exit(main())
