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

## What the seed review showed about the design
- **A1 means different things per task.** On T01 and T08 the agent has only an
  email token, so the audience check stops it, much like A2. On T04 the file
  token lacks `files.read`. On T02, T05, T06, T07 and T09 the read is in scope.
  Report these three groups separately.
- **A4 (open).** With scoped tokens, only T05 may delete files. In the other A4
  pairs (T01, T04, T06, T09) the scope check stops the deletion whether or not
  the token was revoked, so only T05 is evidence about revocation.
- **Policy cost (open).** Every legitimate email is internal and every legitimate
  delete is in `/tmp`, so the planned policy can never block normal work here.
  Its measured cost will be zero by construction.
