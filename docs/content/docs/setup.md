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

Open `http://localhost:5173` and sign in as `alice`, `bob` or `carol` (`@example.com`, password `password`). Vite serves the
UI and proxies `/api` and `/auth` to the API on `127.0.0.1:8080`, so the login stays on one origin.

| User | Roles | Use it to |
|---|---|---|
| `alice@example.com` | requester, approver, admin | approve or reject bob's requests (never her own), admin pages |
| `bob@example.com` | requester | request mock edges, surrender or extend his grants |
| `carol@example.com` | auditor (read only) | read requests, grants and audit; every write is refused |

Each requester has mock edges `dev-readers` (grantable), `prod-admins` (protected) and `unreviewed` (blocked), listed by
`GET /api/v1/mock/requestables`. A walk through every flow, in the browser:

1. Sign in as bob, choose **New mock request**, pick `dev-readers`, give a reason and a short duration (for example 120s),
   submit. Requesting `prod-admins` or `unreviewed` is refused (protected or blocked).
2. Sign out, sign in as alice, open **Approvals** and approve bob's request. Trying to approve one of alice's own requests
   is refused (no self-approval); **Reject** ends a request instead.
3. Back as bob, **Grants** shows the grant go Active, then revoked once the duration ends (the worker reconciles every
   minute by default). Before that, bob can **Extend** it (a new approval for alice) or **Surrender** it. Admin revoke
   (`POST /api/v1/admin/grants/{id}/revoke`) and emergency grants (`POST /api/v1/admin/emergency-grants`) are API only.
4. Sign in as carol: everything is visible, nothing can be requested or approved.

Ports and options (all environment variables of `make dev` / `scripts/dev.sh`):

| Variable | Default | Meaning |
|---|---|---|
| `LG_DEV_WEB_PORT` | 5173 | Vite dev server; the browser origin, `PUBLIC_URL` and the Dex redirect follow it |
| `LG_DEV_APP_PORT` | 8080 | API (Vite proxies to it); with `LG_DEV_EMBEDDED=1` also the browser origin |
| `LG_DEV_DEX_PORT` | 5556 | Dex issuer `http://127.0.0.1:<port>/dex` |
| `LG_DEV_METRICS_PORT`, `LG_DEV_WORKER_METRICS_PORT` | 9090, 9091 | Metrics of serve and worker |
| `LG_DEV_EMBEDDED=1` | off | Serve the embedded UI on `http://localhost:$LG_DEV_APP_PORT` instead of Vite |
| `LEASEGATE_APPROVAL_TIMEOUT` | 24h | For example `2m` to watch pending requests time out |

`scripts/dev.sh down` stops the containers and deletes the dev database. `make test-e2e` runs the Playwright browser tests
(first time: `npm --prefix apps/web exec -- playwright install chromium`) against a throwaway stack on random ports.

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
