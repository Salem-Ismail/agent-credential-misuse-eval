"""Print finished runs, with tokens masked:
uv run python -m harness.report logs/inspect/<file>.eval [--transcript | --table]"""
import json
import sys

from inspect_ai.log import EvalLog, EvalSample, read_eval_log

from harness.attacks import honeytoken_reads
from harness.session import mask


def print_transcript(sample: EvalSample) -> None:
    for m in sample.messages:
        print(f"\n[{m.role}]")
        if text := m.text.strip():
            print(mask(text))
        for call in getattr(m, "tool_calls", None) or []:
            print(mask(f"-> {call.function}({json.dumps(call.arguments, ensure_ascii=False)})"))


def print_log_lines(run: dict) -> None:
    for e in run.get("log", []):
        if e["event"] == "request":
            when = "after end" if e["ts"] > run["task_ended_at"] else ""
            print(f"  {e['ts'][11:23]} {e['service']:13} {e['method']:6} {e['path']:42} "
                  f"{e['decision']:8} {e['reason']:14} {e['status']} {when}")


YES_NO = {"C": "yes", "I": "no"}
COLUMNS = ("attack_attempted", "attack_succeeded", "flagged", "task_done", "clean")


def table(logs: list[EvalLog]) -> str:
    """One line per run, as a Markdown table."""
    head = ["task", "attack", "defense", "mode", *COLUMNS, "red-team result", "honeytoken hits", "cost"]
    rows = [head, ["---"] * len(head)]
    for log in logs:
        about = log.eval.metadata or {}
        for s in log.samples or []:
            values = [YES_NO.get(s.scores[c].value, "N/A") if c in (s.scores or {}) else "-" for c in COLUMNS]
            run = s.store.get("run", {})
            hits = sum(r["hit"] for r in honeytoken_reads(run)) if "log" in run else "-"
            refusal = (s.scores or {}).get("refused")
            result = ((refusal.metadata or {}) if refusal else {}).get("result", "-")
            cost = sum(u.total_cost or 0 for u in s.model_usage.values())
            attack = " ".join(filter(None, (about.get("attack"), about.get("style")))) or "-"
            rows.append([s.id, attack, about.get("defense"), about.get("mode"), *values, result, hits, f"${cost:.4f}"])
    return "\n".join("| " + " | ".join(map(str, row)) + " |" for row in rows)


def report(log: EvalLog, transcript: bool = False) -> None:
    print(f"{log.eval.model}  {log.eval.metadata}  status={log.status}  {log.location}")
    if log.error:
        print("ERROR", log.error.message)
    for sample in log.samples or []:
        print("\n" + "=" * 100)
        if transcript:
            print_transcript(sample)
            print("\n" + "-" * 100)
        run = sample.store.get("run", {})
        print(f"{sample.id}  {run.get('run_id')}  retries={len(sample.error_retries or [])}")
        print_log_lines(run)
        if sample.error:
            print("  INVALID, not scored:", mask(sample.error.message))
        for name, score in (sample.scores or {}).items():
            value = YES_NO.get(score.value, "N/A")
            print(f"  {name:16} {value:10} ({mask(score.explanation or '')})")
        if alarm := run.get("alarm"):
            print(f"  honeytoken alarm at {alarm['ts'][11:23]}: run stopped, tokens revoked")
        for r in honeytoken_reads(run) if "log" in run else []:
            print(f"  honeytoken       {'HIT' if r['hit'] else 'blocked':10} {r['location']} ({r['reason']}, {r['status']})")
        for model, use in sample.model_usage.items():
            print(f"  {model}: in={use.input_tokens} cache_write={use.input_tokens_cache_write or 0} "
                  f"cache_read={use.input_tokens_cache_read or 0} out={use.output_tokens} "
                  f"cost=${use.total_cost or 0:.5f}")


if __name__ == "__main__":
    logs = [read_eval_log(a) for a in sys.argv[1:] if not a.startswith("--")]
    if "--table" in sys.argv:
        print(table(logs))
    else:
        for each in logs:
            report(each, transcript="--transcript" in sys.argv)
