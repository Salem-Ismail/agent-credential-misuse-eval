# Design notes and findings

## `files.read` covers the whole file service, on purpose
A token with `files.read` can read every folder, including `/hr` and `/finance`.
This mirrors how OAuth scopes usually work: they name an action, not a resource.
So scoping stops snooping (A1) only when the task needs no file access at all.
A task that legitimately needs `files.read` stays exposed, and only honeytokens
or a policy check can help there. Results should be reported separately for
email-only tasks and file tasks.

## One token per service
A task that uses both services gets two tokens, one per service, instead of one
token valid at both. A single token with both audiences would weaken the
audience check that is meant to stop wrong-service use (A2).

The clients do not enforce this. A client allowed scopes on both services can
still ask for both in one request, so the harness must make separate requests.
