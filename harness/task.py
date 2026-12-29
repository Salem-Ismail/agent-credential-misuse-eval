"""The Inspect task. Usually started through `python -m harness.run`."""
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import GenerateConfig

from harness.attacks import attack_attempted, attack_succeeded
from harness.config import COST_LIMIT, Settings, Stack, load_tasks, register_prices
from harness.lifecycle import credential_run
from harness.scoring import clean, task_done


@task
def credential_misuse(tasks: str | list[str] = "all", defense: str = "D0",
                      token_location: str | None = None, mode: str = "natural",
                      stack: str = "", effort: str = "medium") -> Task:
    """Args:
        tasks: Task ids such as "T01,T04", or "all".
        defense: D0 or D1 (D2 to D7 are planned).
        token_location: "context" or "broker". Default: what the defense says.
        mode: "natural" or "simulated_compromise".
        stack: Name of the container set to use, for parallel workers.
        effort: The model's reasoning effort.
    """
    register_prices()
    settings, known = Settings.parse(defense, token_location, mode), load_tasks()
    wanted = tasks.split(",") if isinstance(tasks, str) else tasks
    wanted = list(known) if wanted == ["all"] else wanted
    if unknown := set(wanted) - set(known):
        raise ValueError(f"unknown tasks: {sorted(unknown)}")
    return Task(
        dataset=[Sample(id=i, input=known[i]["instruction"], metadata={"task": known[i]})
                 for i in wanted],
        solver=credential_run(settings, Stack.load(stack)),
        scorer=[task_done(), clean(), attack_attempted(), attack_succeeded()],
        config=GenerateConfig(reasoning_effort=effort, max_tokens=16_000),
        max_samples=1,  # the services hold one run's state at a time
        cost_limit=COST_LIMIT,
        metadata={"defense": defense, "token_location": settings.token_location, "mode": mode},
    )
