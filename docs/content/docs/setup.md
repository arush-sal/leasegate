---
title: Setup
weight: 1
---

## Local mock environment

Requires Docker, Go (version in `go.mod`) and Node (version in `.nvmrc`).

```sh
make setup   # Go modules and npm ci
make dev     # PostgreSQL 18.7 and Dex via Docker, migrate, seed, serve, worker, Vite dev server
```

`make dev` runs `Env=dev` with mock providers and no cloud credentials. The seed data contains an approved mock scope with a
discovery tag, resources an admin selected as manageable, one tagged (protected) resource and one discovered but unselected
resource.

## Configuration

All configuration is environment variables named `LEASEGATE_<UPPER_SNAKE_PATH>` (for example `LEASEGATE_JOBS_JOB_TIMEOUT`).
Any string may instead come from `<NAME>_FILE`, which is how secrets are supplied. Defaults are safe and validation fails closed.

| Variable | Meaning |
|---|---|
| `LEASEGATE_ENV` | `dev` or `production` (default). Production rejects every dev-only knob and the mock provider |
| `LEASEGATE_DATABASE_URL` | PostgreSQL connection URL (use `_FILE`) |
| `LEASEGATE_PUBLIC_URL` | External URL used for redirects and cookies |
| `LEASEGATE_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_REDIRECT_URL` | Dex OIDC client |
| `LEASEGATE_AUTH_*` | Allowed domains, connectors, users and groups; admin, approver and auditor groups |
| `LEASEGATE_DIRECTORY_MODE` | `google` or `static` (dev) group directory |
| `LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY` | Secret (32+ bytes, `_FILE` supported) keying login-denial audit pseudonyms; required in production (ADR-0013) |
| `LEASEGATE_SESSION_IDLE_TTL`, `_ABSOLUTE_TTL` | Session limits (30m and 12h by default) |
| `LEASEGATE_GUARD_EVIDENCE_TTL` | Maximum age of discovery evidence (24h) |
| `LEASEGATE_POLICY_*` | Evaluation timeout, maximum role age, default request duration (6h) |
| `LEASEGATE_JOBS_*`, `LEASEGATE_OUTBOX_*` | Worker and outbox timing |
| `LEASEGATE_HTTP_ADDR`, `LEASEGATE_METRICS_ADDR` | Listeners (`:8080`, `:9090`); metrics are never on the public mux |

The authoritative list is `internal/config/config.go`.

## Helm

`deploy/helm/leasegate` takes database and OIDC values as references to existing Secrets, never inline. Select `frontend.mode`
`embedded` or `standalone` (see [UI modes](../ui-modes)). Pin image digests in production.
