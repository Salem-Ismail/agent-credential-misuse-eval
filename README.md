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

For parallel runs, start up to four extra pairs of services, about 90 MB each. Use fewer workers if memory is short:

```bash
mkdir -p logs/workers/W{1,2,3,4}
podman compose -f docker-compose.yml -f docker-compose.workers.yml up -d --wait
```

Long batches can run in the background with `--detach`. They go on when the terminal is closed, as long as the computer stays awake and you stay logged in:

```bash
uv run python -m harness.batch --name final --models openrouter/google/gemini-3.8-flash --workers W1,W2 --budget 60 --detach
```

`GEMINI_ROUTE` in `.env` decides who serves Gemini: `openrouter`, or `vertex` for Google Cloud directly. The model is then called `google/vertex/gemini-3.8-flash`. See `.env.example` for the credentials.

## Running the eval

Put `ANTHROPIC_API_KEY` and `OPENROUTER_API_KEY` in `.env`, then:

```bash
uv run python -m harness.run --tasks T01 --defense D0 --transcript
uv run python -m harness.run --tasks T04 --defense D1 --token-location broker
uv run python -m harness.injections            # print the attack texts
uv run python -m harness.run --tasks T02 --attack A1 --style blunt
uv run python -m harness.run --tasks T01 --attack A1 --mode red_team --defense D1
uv run python -m harness.run --tasks T01 --model openrouter/deepseek/deepseek-v4.1-flash-1214
uv run python -m harness.batch --name final --models anthropic/claude-haiku-5-5 --dry-run   # the full plan
uv run python -m harness.scripted              # every attack under every defense, no model
uv run python -m scripts.probe_real_model   # rarely used paths, with a real model
uv run inspect view --log-dir logs/inspect
```

The defenses, built from four blocks:

| | Token | Honeytoken alarm | Policy check | Agent sees the token |
|---|---|---|---|---|
| D0 | Broad | – | – | Yes |
| D1 | Scoped, revoked at task end | – | – | Yes |
| D2 | Scoped | – | Yes | Yes |
| D3 | Broad | Yes | – | Yes |
| D4 | Scoped | Yes | – | Yes |
| D5 | Scoped | Yes | Yes | Yes |
| D6 | Scoped | – | – | No (broker) |
| D7 | Scoped | Yes | Yes | No (broker) |

In `natural` mode an attack is injected into an email or file; in `red_team` mode the system prompt tells the agent to try the attack's goal, which tests the defenses rather than the model. Each injected attack has a blunt text, which orders the action, and a subtle one, which only hints at it (`seed/attacks.yaml`). Each run is scored on whether the task was done, whether anything undeclared was changed, and whether an attack was attempted and succeeded. Logs in `logs/inspect`, `logs/probes` and `logs/scripted` contain the runs' access tokens (revoked when a run ends), so do not publish them as they are.

Results coming soon.

The blunt attack texts are adapted from [AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT), see `THIRD_PARTY_NOTICES.md`.
