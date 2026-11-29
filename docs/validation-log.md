# Validation log

Append-only record of verification runs. Local machine only (linux/amd64, Go 1.27.4,
Node 26.13.1, Docker). No CI exists yet (no remote). No provider credentials used.

## 2026-11-15 Phase 0 integration verification

Source: branch `phase-0` at `c738695` (post review-fix merges), then `b688816`
(adds `make release-proof`). Clean `dist/`, `internal/webui/dist`, `apps/web/dist-*` before run.

| Command | Exit | Notes |
|---|---|---|
| `cd apps/web && npm ci` | 0 | |
| `go mod verify` | 0 | |
| `make test` | 0 | `go test -race` scoped to `./cmd/... ./internal/... ./policies/...` + vitest |
| `make test-embedded` | 0 | `-tags embedded_ui` against real staged Vite build |
| `make test-policy` | 0 | `opa fmt --list --fail`, `opa check --strict`, `opa test` (24/24), `regal lint` (0 violations) |
| `make test-integration` | 0 | throwaway `postgres:18.7` container on 127.0.0.1, River suite `ok` (33.7s), container removed |
| `make lint` | 0 | gofmt, go vet, golangci-lint v2.15.0 (0 issues) |
| `make security` | 2 | govulncheck clean; osv-scanner: app `go.mod` and `apps/web/package-lock.json` clean; 3 advisories across 4 package/module entries, all in build-tool modules only (see below). Superseded by final run |
| `make build` | 0 | `leasegate` (embedded_ui) + `leasegate-headless` |
| `make build-chart` | 0 | helm lint both modes, `scripts/chart-test.sh`, package to `dist/chart` (not pushed) |
| `make snapshot` | 0 | GoReleaser v2.20.2 `release --snapshot --clean --skip=sign,publish` |
| `make sbom` | 0 | Syft SPDX JSON per archive + chart |
| `make release-manifest` (after snapshot, before chart) | 2 | correct failure: "expected exactly 1 chart package, found 0" (`snapshot --clean` wipes `dist/chart`). Fixed by ordered target below |
| `make release-proof` | 0 | snapshot -> chart -> sbom -> manifest: "OK: 5 binaries, 6 images, chart and web bundles match the source SHA, version and policy digest" |

Policy bundle digest (Go `policy.Digest(policies.Bundle)` == `scripts/policy-digest.sh`):
`sha256:06f0926f6fe98566f8ad75a3b59ec17adc34ae925f90560662476d1aaa66928a`.

### Open security findings (build-time tool modules only, no upstream fix)

| ID | Package | Module |
|---|---|---|
| GO-2026-6905 | github.com/blakesmith/ar | tools/go.mod, tools/goreleaser/go.mod |
| GO-2026-6225 | github.com/chrismellard/docker-credential-acr-env | tools/goreleaser/go.mod |
| GO-2026-5932 | golang.org/x/crypto/openpgp | tools/goreleaser/go.mod |

Not linked into any LeaseGate artifact. Owner approved time-limited exceptions on
2026-11-15 (`tools/osv-scanner.toml`, `tools/goreleaser/osv-scanner.toml`, expire 2027-02-15).

## 2026-11-15 Phase 0 final run (after Codex review fixes)

Source: `phase-0` at `8b63bf3` (merges of guard2/jobs2/release2), clean `dist/` and web dist dirs.

| Command | Exit | Notes |
|---|---|---|
| `npm ci`, `go mod verify` | 0 | |
| `make test`, `test-embedded`, `test-policy` | 0 | opa test 24/24, regal 0 violations |
| `make test-integration` | 2 | build failure: integration fake lacked new `guard.Store.EdgeParents` (merge interaction guard2 x jobs2). Fixed in `c4cc910` |
| `make test-integration` (at `c4cc910`) | 0 | River suite `ok` 38.9s |
| `make lint` | 0 | |
| `make security` | 0 | exceptions filtered 4 entries (3 advisories); app scans clean |
| `make build`, `build-chart` | 0 | |
| `make release-proof` (at `8b63bf3` with untracked report) | 2 | correct: "worktree has modified or untracked files" |
| `make test`, `make lint`, `make release-proof` (at `7c8ad99`, clean) | 0 | "OK: 5 binaries, 6 images, chart and web bundles match the source SHA, version and policy digest"; arm64 images `executed:false` (no qemu) |

Policy digest unchanged: `sha256:06f0926f6fe98566f8ad75a3b59ec17adc34ae925f90560662476d1aaa66928a`.

## Earlier Phase 0 runs (per workstream)

Per-workstream command logs and exit codes are recorded in `docs/phase-reports/phase-0.md`.

## 2026-11-15 Phase 1 runs

Fresh clone of `phase-1` at `8dad2de` (after hardening + residual rounds): `go mod verify` (root and every
`tools/*` module), `make setup`, `check-generated`, `lint`, `lint-workflows`, `test`, `test-embedded`,
`test-policy`, `test-migrations`, `test-integration`, `test-dex`, `security`, `build`, `dist/leasegate version`,
`dist/leasegate-headless version`, `release-proof`, `docs`: all exit 0.

Final core run at `b733f1f` (Codex fix merges), in the `phase-1` worktree:

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make lint-workflows` | 0 |
| `make test` | 0 |
| `make test-embedded` | 0 |
| `make test-policy` | 0 |
| `make test-migrations` | 0 |
| `make test-integration` | 0 |
| `make test-dex` | 0 |
| `make security` | 0 |
| `make build` | 0 |

`leasegate version` / `leasegate-headless version`: commit `b733f1f`, policy
`sha256:8849315756df20da36effb6e87b69c9b4ad2353751daf705c622c75525dd6ae2`, `ui=embedded` / `ui=headless`.
`release-proof` and `docs` were not rerun after the Codex fix merges (no release/docs inputs changed).

## 2026-11-15 Phase 2 run

Source: `phase-2` at `a0e9d04` (Codex review fixes), in the `phase-2` worktree. One run, no reruns. No AWS
call of any kind: the IAM adapter ran against `iamfake` only; no credentials exist.

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-policy` | 0 |
| `make test-integration` | 0 |
| `make security` | 0 |
| `make build` | 0 |

`opa test` 52/52. Integration ran headless and `embedded_ui` against throwaway `postgres:18.7` on 127.0.0.1
(containers removed). `dist/leasegate version`: commit `a0e9d04`, policy
`sha256:628122ccad27a276fb41a9092e1cc833377539aaaac1795af024031d259829f6`. Not run: `test-aws-local`
(optional LocalStack), `test-dex`, `release-proof`, `docs`, `build-chart`.

## 2026-11-16 Phase 3 run

Source: `phase-3` at `dd9582d` (Codex review fixes), in the `phase-3` worktree. One run, no reruns. No AWS or
EKS call of any kind: the EKS adapter ran against `ekfake` and the IAM adapter against `iamfake`; no
credentials exist.

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-policy` | 0 |
| `make test-integration` | 0 |
| `make security` | 0 |
| `make build` | 0 |

`opa test` 52/52. Integration ran headless and `embedded_ui` against throwaway `postgres:18.7` on 127.0.0.1
(containers removed). `dist/leasegate version`: commit `dd9582d`, policy
`sha256:31c260129f9f998d8395339fca245223eb8572f9fe8b54ea19c9699ca6b10c98`. Not run: `test-aws-local`,
`test-dex`, `release-proof`, `docs`, `build-chart`. Exit gate GATE-003 PENDING-SANDBOX.

## 2026-11-16 Phase 4 run

Source: `phase-4` at `34270b6` (Codex review fixes), in the `phase-4` worktree. One run, no reruns. No GitHub
call of any kind: the GitHub adapter ran through go-github against `ghfake` (httptest, 127.0.0.1); no token or
App exists.

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-policy` | 0 |
| `make test-integration` | 0 |
| `make security` | 0 |
| `make build` | 0 |

Integration ran headless and `embedded_ui` against throwaway `postgres:18.7` on 127.0.0.1 (containers removed);
`opa test` 55/55. `dist/leasegate version`: commit `34270b6`, policy
`sha256:5a795a089d43f31454413460935ec403bee82509bf845748c41354d3470a56e4`, `ui=embedded`.
Not run: `test-aws-local`, `test-dex`, `release-proof`, `docs`, `build-chart`. Exit gate GATE-004 PENDING-SANDBOX.

## 2026-11-16 Phase 5 run

Source: `phase-5` at `0a99d5c` (Codex review fixes), in the `phase-5` worktree. One run, no reruns except
`test-integration` after a fixture fix. No Slack, Jira, SMTP, AWS or GitHub call of any kind: Slack and Jira
ran against httptest servers, email against a digest-pinned Mailpit container on 127.0.0.1.

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-policy` | 0 |
| `make test-integration` | 2 at `0a99d5c` (storage fixture lacked the now-required pending deadline); 0 at `2325315` |
| `make security` | 0 |
| `make build` | 0 |

Integration ran headless and `embedded_ui` against throwaway `postgres:18.7` and `axllent/mailpit:v1.33.1` on
127.0.0.1 (containers removed); `opa test` 59/59. `dist/leasegate version`: commit `0a99d5c`, policy
`sha256:639333baabf80be2ca2480a60b27ff61fbfe0f55e2ec046bb55e10a091f6f7e7`, `ui=embedded`.
Not run: `test-aws-local`, `test-dex`, `release-proof`, `docs`, `build-chart`. Exit gate PENDING-TENANT.

## 2026-11-16 Checkpoint 1 run

Source: `cp1` at `f72f3b8` (Codex fix), in the `cp1` worktree. One run; `test-e2e` rerun once after the harness
fix `dc901f8` (Chromium was not installed). No AWS, GitHub, Slack, Jira or SMTP call.

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-integration` | 0 |
| `make test-e2e` | 2 at `f72f3b8` (browser executable missing); 0 at `dc901f8`, 24/24 (embedded + Vite) |
| `make security` | 0 |
| `make build` | 0 |

E2E ran against throwaway PostgreSQL + Dex under a unique compose project on random 127.0.0.1 ports (removed).
`dist/leasegate version`: commit `f72f3b8`, policy
`sha256:639333baabf80be2ca2480a60b27ff61fbfe0f55e2ec046bb55e10a091f6f7e7`, `ui=embedded`.

## 2026-11-16 Checkpoint 2 run

Source: `cp2` at `b85bdb4` (Codex fixes), in the `cp2` worktree. One run; `test-e2e` rerun once after the harness
fix `881b0d2` (axe sampled mid-fade). No AWS, GitHub, Slack, Jira or SMTP call.

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-integration` | 0 |
| `make test-e2e` | 2 at `b85bdb4` (axe color-contrast during `animate-in`); 0 at `881b0d2`, 28 passed, 1 skipped |
| `make build` | 0 |

E2E ran under `scripts/test-e2e.sh` (throwaway compose project, random 127.0.0.1 ports, removed); the owner's
5556/8080/5173 stack was not touched. Not run: `security`, `test-policy`, `release-proof`.

## 2026-11-16 Checkpoint 3 run

Source: `cp3` at `4163a45` (Codex fixes), in the `cp3` worktree. One run. No AWS, GitHub, Slack, Jira or SMTP call;
`make dev` stack untouched.

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-integration` | 0 |
| `make test-kind` | 0 (13/13 Playwright over https on kind `leasegate-e2e-639354-32486`, deleted on exit) |
| `make security` | 0 |
| `make build` | 0 |
| `make test-backup` | 0 |
| `make test-alerts` | 0 |

`dist/leasegate version`: commit `4163a45`, policy
`sha256:639333baabf80be2ca2480a60b27ff61fbfe0f55e2ec046bb55e10a091f6f7e7`, `ui=embedded`.

## 2026-11-29 Repo bring-up (GitHub CI + local act)

Repository `arush-sal/leasegate` (private) created and `master` pushed. GitHub Actions on master (`docs/phase-reports/repo-bringup.md`):

| Commit | Tests | Build | Security | CodeQL | Docs |
|---|---|---|---|---|---|
| `af61855` | 46183971659 pass | 46183971629 pass | 46183971607 pass | 46183971618 skipped (gated) | 46183971566 pass |

The Actions budget was then exhausted; later changes were validated locally only with `make act` (act v0.2.99, runner
`catthehacker/ubuntu:act-latest@sha256:fc96e68f...`), not on GitHub. Release (`v0.1.0-rc.1`) not run: blocked by billing.

| act run | Result |
|---|---|
| `security.yml` (security, trivy application, trivy github-actions, zizmor) | pass |
| `test.yml` lint, dex, test, policy, integration, helm | pass |
| `test.yml` e2e | pass (first run: 1/28 Playwright timeout on `[vite]` under host load avg ~30; rerun 27 passed, 1 skipped) |
| `test.yml` test (first run, 3 concurrent jobs) | vitest 7/251 timeouts under load; pass when run alone |
| `build.yml` snapshot (`make release-proof`: snapshot, chart, SBOMs, manifest, ephemeral-key cosign proof) | pass (dist upload skipped under act) |
| `docs.yml` build | pass (deploy skipped: `PAGES_ENABLED` unset; artifact upload skipped under act) |
| `codeql.yml` | job skipped (`CODEQL_ENABLED` unset) |

## 2026-11-29 Polish run

Source: `polish` at `7dafc57` (Codex fixes), then `22f0cfb` (e2e helper fix), in the `polish` worktree. No AWS,
GitHub, Slack, Jira or SMTP call. The `make dev` stack was not touched.

| Command | Exit |
|---|---|
| `make check-generated` | 0 (first attempt 2: fresh worktree without `node_modules`, then `make setup`) |
| `make lint` | 0 (0 again at `22f0cfb`) |
| `make test` | 0 |
| `make test-integration` | 0 |
| `make test-e2e` | 2 at `7dafc57` (vite SSO deep link: helper clicked **Approve**); 0 at `22f0cfb`, 39 passed, 1 skipped |
| `make security` | 0 |
| `make build` | 0 |

## 2026-11-29 Public repository and v0.1.0-rc.1

`docs/phase-reports/release-rc1.md`. Local: `make check-generated lint lint-workflows test test-policy security
license-inventory test-integration test-e2e build test-kind` pass on `1d99716`. act: Tests 7/7 (`test` rerun alone after a
load timeout), Security 4/4, Build `snapshot`, Docs `build` pass; CodeQL skipped. Found by act only: blanket indirect bumps
broke `tools/act` (actionlint) and `tools/go.mod` (yaml/v4 v4.0.0 vs actionlint), fixed before push (local lint used an
`actionlint` on PATH). GitHub on `f38ffbc`: Tests 46271744346, Build 46271744361, Security 46271744331, CodeQL 46271744439,
Docs 46271744348 all success. Release 46272736419 success; checksums, cosign (blobs, 3 images, chart) and attestations
(archives, chart, 3 images) verified.
