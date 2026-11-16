# Checkpoint 1 report: working login and testable flows

Date: 2026-11-16. Branch: `cp1`, base `master` (`0d7223f`, Phase 5 merge). Not merged.

## Recommendation

**GO for owner testing.** `make dev` now gives a single browser origin (`http://localhost:5173`) where alice, bob
and carol can sign in and drive every mock-provider flow. 24/24 Playwright specs pass against both the embedded
binary and the Vite proxy (the `make dev` path). Codex said NO-GO on one MEDIUM test-flakiness finding; it is fixed.

## What was broken

1. **Login from `:8080` ended on a 404.** The Dex callback succeeded, then redirected to `/`; the dev binary is
   headless (no embedded UI), so `/` answered `404 page not found`.
2. **Login from `:5173` showed raw JSON** `login not started or already used`. `PUBLIC_URL` and the OIDC redirect
   pointed at `:8080` while the browser started on `:5173`, so the login state cookie set on one origin was missing
   on the other; the single-use callback then failed, and the API wrote its JSON error straight into the browser.
3. **No login page and no UI to request a mock grant.** The SPA had no `/login` view and only an IAM request form,
   so with the mock provider there was no browser path to request, approve or watch a grant.

## Root causes

- Two origins in dev (Vite :5173 and API :8080) for one cookie-bound OIDC flow.
- Auth failures returned JSON regardless of client type.
- Headless dev binary had no landing for `/`.
- The UI had never been built for the mock provider, and there was no browser test to catch any of this.

## What changed

| Area | Change | Commit |
|---|---|---|
| Auth | Browser (`Accept: text/html`) login/callback failures redirect to `<PUBLIC_URL>/login?error=<code>` (`login_expired`, `login_failed`, `not_permitted`, `unavailable`); API clients keep JSON | `811fc24` |
| API | Public `GET /api/v1/meta` (env, providers mode); `GET /api/v1/mock/requestables`; headless dev `/` links to `PUBLIC_URL`; dev seed: mock principals and `dev-readers` / `prod-admins` / `unreviewed` edges | `6f1814b` |
| Dev | `make dev` is single-origin: PUBLIC_URL and redirect = `http://localhost:5173`, Vite (strict port) proxies `/api` and `/auth` to `127.0.0.1:$LG_DEV_APP_PORT`, `changeOrigin` off; readiness wait and banner; `LG_DEV_EMBEDDED=1`; carol is auditor only | `fa4e595` |
| Web | `/login` page with allow-listed error messages and dev-only user hints; mock request form; refresh controls | `229eac1` |
| E2E | Playwright 1.65.1 suite, embedded + Vite projects, throwaway compose project on random 127.0.0.1 ports; CI job; setup walkthrough | `229eac1`, `5847fb8` |
| Review fix | Expiry spec asserts persisted `activated_at` and REVOKED instead of catching the 8 s ACTIVE label | `f72f3b8` |
| Test harness | `make test-e2e` installs the pinned Chromium on first run (a fresh checkout failed every spec) | `dc901f8` |
| Licences | Playwright (Apache-2.0, dev only) in `docs/license-risk-matrix.md`; not distributed, so no THIRD_PARTY_NOTICES entry | `d7b0f03` |

## How to test manually

1. `make setup && make dev`. Wait for the banner. Open **http://localhost:5173** (not :8080).
2. **Sign in with SSO**; Dex users `alice@example.com`, `bob@example.com`, `carol@example.com`, password `password`.
   Use a private window or sign out between users.
3. As **bob**: Requests -> **New mock request** -> `dev-readers`, duration `120`, a reason -> Submit.
   Try `prod-admins`: refused as protected, no request created.
4. As **alice**: Approvals -> open bob's request -> **Approve**. Open a request alice made herself and press Approve:
   refused (no self-approval). Approve or **Reject** (with a reason) another of bob's requests; bob sees the reason.
5. As **bob**: Grants -> **Refresh grants**: the grant shows "verified active", then after the duration
   "edge revoked; existing sessions may persist" (worker reconciles about every minute in dev). On a fresh grant,
   **Extend** (duration + reason) creates a pending request for alice; **Surrender** revokes it now.
6. As **carol**: requests, grants and audit are visible; no request/approve actions; writes return 403.
7. A bad URL such as `http://localhost:5173/auth/callback?state=x&code=y` lands on the login page with a friendly error.
8. Optional: `LEASEGATE_APPROVAL_TIMEOUT=2m make dev` to watch a pending request time out. `scripts/dev.sh down` cleans up.

## Validation (one run, at `f72f3b8`)

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-integration` | 0 |
| `make test-e2e` | 2 at `f72f3b8` (Chromium not installed: every spec failed to launch); 0 at `dc901f8` (24/24) |
| `make security` | 0 |
| `make build` | 0 |

E2E used compose project `leasegate-e2e-<pid>-<rand>` on random 127.0.0.1 ports; containers removed afterwards.
The owner's `leasegate-dev` stack and ports 5556/8080/5173/9090/9091 were not touched. No AWS, GitHub, Slack, Jira
or SMTP calls.

## Codex review

| Severity | Finding | Resolution |
|---|---|---|
| Medium | `apps/web/e2e/request.spec.ts:21`: expiry spec must observe the 8 s ACTIVE window and can fail on correct behaviour | Fixed in `f72f3b8`: poll `GET /api/v1/grants/{id}` until `REVOKED` with `activated_at` set, then check the UI revoked label |

No security regression reported. One fix pass, no re-review.

## Backlog

- Admin revoke and emergency grants are API only (no UI).
- Dev expiry waits for the default worker interval (about a minute); only tests shorten it.
- `make dev` was not re-run in this pass; the Vite-proxy E2E project exercises the same path.
- Checkpoint 2: UI redesign.
