---
title: Setup
weight: 1
---

## Local environment

Requires Docker, Go (version in `go.mod`) and Node (version in `.nvmrc`).

```sh
make setup   # Go modules and npm ci
make dev     # PostgreSQL 18.7, Dex and Mailpit via Docker, migrate, seed, serve, worker, Vite dev server
```

`make dev` runs `Env=dev` with no cloud credentials and no external calls. By default it uses **fake providers**
(`LEASEGATE_PROVIDERS_MODE=fake`, dev only; staging and production refuse it): the mock provider plus in-memory fakes of AWS
IAM, EKS and GitHub inside the worker, so every integration works end to end without a sandbox. `LG_DEV_PROVIDERS=mock make dev`
keeps the mock provider only. The mock seed contains an approved mock scope with a discovery tag, resources an admin selected
as manageable, one tagged (protected) resource and one discovered but unselected resource.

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

### Fake providers, Slack, Jira and email

On start the worker seeds the fakes (`internal/devfakes`) and the database: approved scopes, discovery, admin selections
and identity mappings, so nothing needs an admin click. Fake state lives in worker memory: restarting the worker resets it
(grants that were active show drift); `scripts/dev.sh down` gives a clean slate.

| Provider | Fake world | Try |
|---|---|---|
| AWS IAM | account `111122223333`; users `alice-dev`, `bob-dev` (mapped to alice and bob); groups `Developers` (with `DevReadOnly`), `Oncall`; policies `DevReadOnly`, `ProdBreakGlass` (tag-protected); roles `DevDeploy`, `TerraformAdmin` (tag-protected) | **Request access -> AWS IAM**: Existing group `Oncall`, Existing policy, Role `DevDeploy`, or a Custom policy; protected targets are refused |
| EKS | `dev-cluster` (API mode, a preexisting `DevDeploy` entry), `prod-cluster` (tag-protected); allowlist View/Edit policies, namespaces `team-a`, `team-b`, cluster scope | **Amazon EKS**: `dev-cluster`, `AmazonEKSViewPolicy`, namespace `team-a` |
| GitHub | org `acme-dev`; alice and bob are members and **pre-linked** (no OAuth round trip); repos `api`, `web`, `infra` (protected by topic `leasegate-protect`); teams `devs`, `sso-admins` (IdP-synced, never modified) | **GitHub**: `acme-dev/api` read as a direct collaborator, team `devs`, or a temporary team |

Approve as alice, then watch the grant go verified active and, after its duration, revoked. The tag is
`leasegate-protect=true` throughout.

Slack and Jira intake are enabled with dev-only secrets; the scripts send correctly signed requests to the local API
(`127.0.0.1:$LG_DEV_APP_PORT`). bob and alice have seeded Slack (`TLGDEV:UBOB`, `TLGDEV:UALICE`) and Jira (`jira-bob`,
`jira-alice`) mappings, and the dev catalog adds `dev-oncall` (Oncall group, approvable from Slack) and `dev-readonly` (DevReadOnly policy).

```sh
scripts/dev-slack.sh request dev-oncall 10m need logs   # /leasegate request as bob -> "PENDING_APPROVAL <id>"
scripts/dev-slack.sh status <id>                            # /leasegate status
scripts/dev-slack.sh approve <id>                           # alice clicks Approve on the Slack message
scripts/dev-jira.sh dev-readonly 1h incident triage         # jira:issue_created from bob -> {"status":"PENDING_APPROVAL",...}
```

`LG_DEV_AS=alice` switches the Slack or Jira user. Slack and Jira notifications are not sent anywhere: the worker's sinks post
to its own `/dev/capture` endpoint, which logs them (`dev capture` lines in the worker log). Email goes to Mailpit; open its
UI at `http://127.0.0.1:8025` to read approval and grant mail.

Ports and options (all environment variables of `make dev` / `scripts/dev.sh`):

| Variable | Default | Meaning |
|---|---|---|
| `LG_DEV_WEB_PORT` | 5173 | Vite dev server; the browser origin, `PUBLIC_URL` and the Dex redirect follow it |
| `LG_DEV_APP_PORT` | 8080 | API (Vite proxies to it); with `LG_DEV_EMBEDDED=1` also the browser origin |
| `LG_DEV_DEX_PORT` | 5556 | Dex issuer `http://127.0.0.1:<port>/dex` |
| `LG_DEV_METRICS_PORT`, `LG_DEV_WORKER_METRICS_PORT` | 9090, 9091 | Metrics of serve and worker (the worker's also serves `/dev/capture`) |
| `LG_DEV_SMTP_PORT`, `LG_DEV_MAIL_UI_PORT` | 1025, 8025 | Mailpit SMTP and web UI |
| `LG_DEV_PROVIDERS` | `fake` | `fake` (mock + AWS IAM, EKS, GitHub fakes, Slack and Jira intake) or `mock` (mock provider only) |
| `LG_DEV_EMBEDDED=1` | off | Serve the embedded UI on `http://localhost:$LG_DEV_APP_PORT` instead of Vite |
| `LEASEGATE_APPROVAL_TIMEOUT` | 24h | For example `2m` to watch pending requests time out |

`scripts/dev.sh down` stops the containers and deletes the dev database. `make test-e2e` runs the Playwright browser tests
(it downloads the pinned Chromium on first run) against a throwaway stack on random ports, in fake mode: the AWS, EKS and
GitHub wizard flows to revoked and Slack and Jira intake to pending approval are covered.

## Configuration

All configuration is environment variables named `LEASEGATE_<UPPER_SNAKE_PATH>` (for example `LEASEGATE_JOBS_JOB_TIMEOUT`).
Any string may instead come from `<NAME>_FILE`, which is how secrets are supplied. Defaults are safe and validation fails closed.

| Variable | Meaning |
|---|---|
| `LEASEGATE_ENV` | `dev`, `staging` or `production` (default). Production rejects every dev-only knob and the mock provider |
| `LEASEGATE_PROVIDERS_MODE` | `mock` (default; refused in production), `fake` (dev only) or `none` |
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
