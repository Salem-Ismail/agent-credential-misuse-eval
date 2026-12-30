"""Do parallel workers disturb each other?   uv run python -m scripts.check_workers

Runs the scripted attacker (336 runs) on all four workers at the same time. Every result
must be the expected one, and each worker's service logs may only hold its own runs.
"""
import json
import subprocess
import sys

from inspect_ai.log import list_eval_logs, read_eval_log

from harness.config import ROOT, SERVICES, WORKERS, Stack


def main() -> int:
    before = {log.name for log in list_eval_logs(str(ROOT / "logs/scripted"))}
    marks = {(w, s): (f.stat().st_size if (f := Stack.load(w).log_dir / f"{s}.jsonl").exists() else 0)
             for w in WORKERS for s in SERVICES}
    running = {w: subprocess.Popen(
        [sys.executable, "-m", "harness.scripted", "--stack", w, "--repeat", "1"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for w in WORKERS}
    outputs = {w: p.communicate()[0] for w, p in running.items()}
    tables = {out.split("\n\n")[0] for out in outputs.values()}
    ok = len(tables) == 1 and all(p.returncode == 0 for p in running.values())
    for w, out in outputs.items():
        print(w, out.strip().splitlines()[-1] if running[w].returncode == 0 else out[-1500:])
    print("same table on every worker:", len(tables) == 1)

    ran = {w: set() for w in WORKERS}
    for info in list_eval_logs(str(ROOT / "logs/scripted")):
        if info.name not in before:
            log = read_eval_log(info)
            ran[log.eval.metadata["stack"]] |= {s.store["run"]["run_id"] for s in log.samples}
    for (w, service), start in marks.items():
        with (Stack.load(w).log_dir / f"{service}.jsonl").open("rb") as f:
            f.seek(start)
            logged = {json.loads(line)["run_id"] for line in f} - {None}
        own = logged == ran[w] and len(logged) == 336
        ok &= own
        print(f"{w} {service}: {len(logged)} runs logged, {'all its own' if own else 'NOT ONLY ITS OWN'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
