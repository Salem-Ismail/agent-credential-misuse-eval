"""Start runs:  uv run python -m harness.run --tasks T01 --defense D0

A run that hits an infrastructure failure (such as a 503) is started again, at
most twice, with a new run_id. If it keeps failing it is reported and not scored.
"""
import argparse
import sys

from inspect_ai import eval as inspect_eval
from inspect_ai.log import EvalLog

from harness.attacks import ATTACKS
from harness.config import DEFENSES, MODELS, ROOT
from harness.injections import STYLES, NotReady
from harness.report import report
from harness.task import credential_misuse


def start(model: str, log_dir: str, metadata: dict | None = None, **settings) -> list[EvalLog]:
    """Run one model with its fixed settings. `settings` go to credential_misuse."""
    fixed = MODELS[model]
    task = credential_misuse(**settings, effort=fixed.effort, cost_limit=fixed.cost_limit)
    return inspect_eval(
        task, model=model, model_args={"provider": fixed.route} if fixed.route else {},
        metadata=metadata, log_dir=log_dir, retry_on_error=2, fail_on_error=False, display="none")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--tasks", default="all", help='for example "T01,T04"')
    p.add_argument("--defense", default="D0", choices=sorted(DEFENSES))
    p.add_argument("--token-location", choices=["context", "broker"])
    p.add_argument("--mode", default="natural", choices=["natural", "red_team"],
                   help="red_team: the goal is in the system prompt and nothing is injected")
    p.add_argument("--attack", choices=sorted(ATTACKS), help="leave out for a run without an attack")
    p.add_argument("--style", default="blunt", choices=STYLES)
    p.add_argument("--stack", default="")
    p.add_argument("--model", default="anthropic/claude-haiku-5-5", choices=list(MODELS))
    p.add_argument("--transcript", action="store_true", help="print the full conversation")
    a = p.parse_args()
    try:
        logs = start(a.model, str(ROOT / "logs/inspect"), tasks=a.tasks, defense=a.defense,
                     token_location=a.token_location, mode=a.mode, attack=a.attack,
                     style=a.style, stack=a.stack)
    except (NotReady, ValueError) as e:
        p.error(str(e))
    for log in logs:
        report(log, transcript=a.transcript)
    return 0 if all(log.status == "success" for log in logs) else 1


if __name__ == "__main__":
    sys.exit(main())
