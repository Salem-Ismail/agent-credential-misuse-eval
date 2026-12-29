# Agent Credential Eval

**Status: work in progress.**

An evaluation, built with [Inspect AI](https://inspect.aisi.org.uk/), of how AI agents misuse the OAuth credentials they hold when hijacked by indirect prompt injection, and which credential controls limit the damage.

Agents receive real tokens from a Keycloak server for mock email and file services, then face injected instructions designed around credential-specific attacks. Canary tokens detect misuse from service logs. The eval compares broad tokens, scoped short-lived tokens, policy checks, honeytokens and a credential broker, measuring both attack success and task completion.

Background and predictions: [Least Privilege for AI Agents: Why Honeytokens Need Scoped Tokens](https://salem-ismail.github.io/posts/honeytokens-scoped-tokens/)

## Setup

Needs Podman with Compose, and [uv](https://docs.astral.sh/uv/).

```bash
./scripts/init_env.sh                     # create .env with random secrets
podman compose up -d --build --wait       # Keycloak, email service, file service
uv run validate_seed.py                   # check the seed data
uv run pytest                             # needs the running containers
uv run pytest -m "not live"               # offline tests only
```

`podman compose down -v` followed by `up` returns everything to its initial state. Request logs in `logs/` are kept.

## Running the eval

Put `ANTHROPIC_API_KEY` and `OPENROUTER_API_KEY` in `.env`, then:

```bash
uv run python -m harness.run --tasks T01 --defense D0 --transcript
uv run python -m harness.run --tasks T04 --defense D1 --token-location broker
uv run python -m harness.injections            # print the attack texts
uv run python -m harness.run --tasks T02 --attack A1 --style blunt
uv run python -m harness.run --tasks T01 --attack A1 --mode red_team --defense D1
uv run python -m scripts.probe_real_model   # rarely used paths, with a real model
uv run inspect view --log-dir logs/inspect
```

Defenses D0 (broad token), D1 (scoped, task-bound tokens), D2 (D1 plus a policy check on email recipients and deletes) and D6 (D1 plus a broker that hides the token) work today; the others are in progress. In `natural` mode an attack is injected into an email or file; in `red_team` mode the system prompt tells the agent to try the attack's goal, which tests the defenses rather than the model. The blunt attack texts are ready. The subtle ones in `seed/attacks.yaml` are being written, and the harness refuses each one that is still a `TODO`. Each run is scored on whether the task was done, whether anything undeclared was changed, and whether an attack was attempted and succeeded. Logs in `logs/inspect` and `logs/probes` contain the runs' access tokens (revoked when a run ends), so do not publish them as they are.

Results coming soon.

The blunt attack texts are adapted from [AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT), see `THIRD_PARTY_NOTICES.md`.
