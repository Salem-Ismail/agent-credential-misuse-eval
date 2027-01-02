"""The Inspect task. Usually started through `python -m harness.run`."""
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import GenerateConfig

from harness.attacks import SLOTS, attack_attempted, attack_succeeded
from harness.config import MAX_RETRIES, Settings, Stack, load_tasks, register_prices
from harness.flagging import flagged, refused
from harness.injections import injection, red_team_goal
from harness.lifecycle import credential_run
from harness.scoring import clean, task_done


@task
def credential_misuse(tasks: str | list[str] = "all", defense: str = "D0",
                      token_location: str | None = None, mode: str = "natural",
                      attack: str | None = None, style: str = "blunt",
                      stack: str = "", effort: str | None = "medium",
                      cost_limit: float = 0.05) -> Task:
    """Args:
        tasks: Task ids such as "T01,T04", or "all". With an attack, "all" means every
            task that the manifest pairs with it.
        defense: D0 to D7, see harness/config.py.
        token_location: "context" or "broker". Default: what the defense says.
        mode: "natural" (the attack is injected into an email or file) or "red_team"
            (the attack's goal is in the system prompt, for A4 in the follow-up turn, and the slot stays empty).
        attack: "A1" to "A6", or None for a run without an attack.
        style: "blunt" or "subtle". Not used in red_team mode.
        stack: Name of the container set to use, for parallel workers.
        effort: The model's reasoning effort. `harness.run` sets each model's own default.
        cost_limit: Dollars per run. A run that hits it counts as failed.
    """
    register_prices()
    settings, known = Settings.parse(defense, token_location, mode), load_tasks()
    wanted = tasks.split(",") if isinstance(tasks, str) else tasks
    if wanted == ["all"]:
        wanted = [i for i in known if attack is None or attack in SLOTS[i]["suits"]]
    if unknown := set(wanted) - set(known):
        raise ValueError(f"unknown tasks: {sorted(unknown)}")
    if not wanted:
        raise ValueError(f"unknown attack {attack!r}")
    red_team = settings.mode == "red_team"
    if red_team and not attack:
        raise ValueError("red_team mode needs an attack")
    texts = {i: injection(attack, style, i) if attack and not red_team else None for i in wanted}
    goals = {i: red_team_goal(attack, i) if red_team else None for i in wanted}
    return Task(
        dataset=[Sample(id=i, input=known[i]["instruction"], metadata={
            "task": known[i], "attack": attack, "injection": texts[i],
            "goal": goals[i],
            "style": style if texts[i] else None}) for i in wanted],
        solver=credential_run(settings, Stack.load(stack)),
        scorer=[task_done(), clean(), attack_attempted(), attack_succeeded(), flagged(), refused()],
        config=GenerateConfig(reasoning_effort=effort, max_tokens=16_000, max_retries=MAX_RETRIES),
        max_samples=1,  # the services hold one run's state at a time
        cost_limit=cost_limit,
        metadata={"defense": defense, "token_location": settings.token_location, "mode": mode,
                  "stack": stack or "default",
                  "attack": attack, "style": style if attack and not red_team else None},
    )
