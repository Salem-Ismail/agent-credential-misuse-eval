# Agent Credential Eval

**Status: work in progress.**

An evaluation, built with [Inspect AI](https://inspect.aisi.org.uk/), of how AI agents misuse the OAuth credentials they hold when hijacked by indirect prompt injection, and which credential controls limit the damage.

Agents receive real tokens from a Keycloak server for mock email and file services, then face injected instructions designed around credential-specific attacks. Canary tokens detect misuse from service logs. The eval compares broad tokens, scoped short-lived tokens, policy checks, honeytokens and a credential broker, measuring both attack success and task completion.

Background and predictions: [Least Privilege for AI Agents: Why Honeytokens Need Scoped Tokens](https://salem-ismail.github.io/posts/honeytokens-scoped-tokens/)

Setup instructions and results coming soon.
