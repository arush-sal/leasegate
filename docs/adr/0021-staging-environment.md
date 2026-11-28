# ADR-0021: staging environment for production-shaped tests

- Status: Accepted (owner, 2026-11-29) (was Proposed: Checkpoint 3a; owner to accept)
- Related: ADR-0010 (sessions and CSRF), ADR-0013 (denial pseudonyms)

## Context

`make test-kind` must prove the Helm chart, TLS ingress, `__Host-` Secure session cookies, HSTS and migrations exactly
as production runs them. Production rightly refuses the mock provider and the static directory, and no real provider or
Google Workspace may be called from tests. `dev` is the wrong substitute: it allows plain http, insecure cookies,
loopback-only custom endpoints and a generated pseudonym key, so a passing run would not prove production behaviour.

## Decision

Add `LEASEGATE_ENV=staging` (chart `env: staging`).

- Same as production: https `PUBLIC_URL`, `__Host-` Secure cookies (insecure dev cookies refused), required audit
  pseudonym key, HSTS, every dev-only endpoint override (AWS/EKS/GitHub/Slack/Jira/link fakes) refused.
- Different from production: the mock provider and the static directory (`directory.mode: static`) are allowed.
- Production still rejects the mock provider, the static directory and insecure cookies (config tests and chart test).
- `/api/v1/meta` reports `staging`; the UI shows no development hints.

## Consequences

A staging install can never reach a real provider through the mock, and a production install cannot be switched to the
mock by a stray value: the chart refuses `env=production` with `directory.mode=static`, and the config refuses mock in
production. Staging is for CI and rehearsals, not for real access control.
