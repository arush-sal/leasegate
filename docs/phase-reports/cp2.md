# Checkpoint 2 report: UI redesign ("A. Clean enterprise")

Date: 2026-11-16. Branch: `cp2`, base `master` `f048a5c`. Not merged.

## Recommendation

**GO for owner review.** All gates exit 0 at `881b0d2` (`test-e2e` needed one harness fix, below). Codex said NO-GO on
one HIGH and two MEDIUM findings; all three are fixed with tests in `b85bdb4`.

## Design summary

- Direction A "Clean enterprise", from the `Main` (sign in) and `CleanDashboard` mockups, plus the diff-style change
  preview and event timeline from `ConsoleDashboard` for approval and grant detail.
- Inter (self-hosted, `@fontsource-variable/inter`, OFL-1.1) for text, JetBrains Mono for ids and ARNs; indigo
  accent on a neutral slate scale; subtle borders and shadows.
- Light and dark themes as CSS variables (Tailwind v4 `@theme`, `.dark` on `<html>`). Shell theme switch
  (system / light / dark), persisted in `localStorage` behind try/catch. Both themes WCAG AA; axe passes in both.
- Status badges: pending amber, active green, expired/revoking orange, revoked slate, blocked/rejected red.
- Empty states, skeleton loaders, toasts; ids in mono with copy; times relative with absolute tooltip.
- `react-router` routes replace the `App.tsx` view switch (deep links reload); Radix primitives; lucide icons.
- CSP unchanged (`style-src 'self'`, `script-src 'self'`): Tailwind classes only, no `style=` props, no CDN.
- Walk-through UX fixes: self-approval reads "You can't approve your own request" and Approve is hidden on own
  requests; Approvals nav resets the detail view.
- Both build modes (`build:embedded`, `build:standalone`) build; API client, CSRF and Idempotency-Key unchanged;
  login error allow-list and dev-hint gating by server env kept.
- Licences: runtime closure in `docs/license-risk-matrix.md` (cp2 additions) and `THIRD_PARTY_NOTICES.md`.

## Screenshots

Opt-in set, light and dark each (`apps/web/e2e/shots.spec.ts`, run with `E2E_SHOTS_DIR=<dir>` under
`scripts/test-e2e.sh`): `01-login`, `02-dashboard`, `03-request-wizard`, `04-approval-detail`, `05-grant-detail`,
`06-audit`, `07-admin`, `08-dashboard-mobile` (`<name>-light.png`, `<name>-dark.png`). Not committed.

## Exit table

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 (web: 41 files, 250 tests) |
| `make test-integration` | 0 |
| `make test-e2e` | 2 at `b85bdb4` (axe color-contrast mid-fade); 0 at `881b0d2`, 28 passed, 1 skipped (screenshots, opt-in) |
| `make build` | 0 |

## Codex findings and resolution

| Severity | Finding | Resolution | Commit |
|---|---|---|---|
| High | `events.ts`: any ending state marked "Verified active" done without `activated_at` | Activation is done only with `activated_at`. An ended or expired grant without it shows a "Never activated" stage in a new `skipped` state ("Rolled back before access was verified active"), styled with a dashed dot and spoken "skipped" | `b85bdb4` |
| Medium | Grant detail had no polling or refresh | "Refresh grant" button; polls every 5 s while `grantPending(state)` (all but ACTIVE, REVOKED, RELEASED, BLOCKED, CANCELLED); audit trail reloads when the grant's `updated_at` changes | `b85bdb4` |
| Medium | Auditors lost the read-only catalog | `/catalog` route (auditor) with `readOnly`, "Catalog" nav entry for auditors | `b85bdb4` |

`test-e2e` failure: axe blends opacity into contrast, and it sampled pages mid `animate-in` fade (`#475569` at
~75% opacity = `#768190`, 3.95:1). The harness now waits for `document.getAnimations()` to finish before axe runs.
Settled tokens are unchanged and pass. Commit `881b0d2`.

## Backlog

- Deep links are not resumed after SSO (callback lands on `/`); marked `ponytail:` in `routes.tsx`.
- Grant detail poll is a fixed 5 s interval with no backoff; move to server push if grant counts grow.
- Requesters reach the catalog only via Request access; a shared `/catalog` with request buttons is optional.
- Screenshot set is opt-in and not run in CI.
