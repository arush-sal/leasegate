# Phase 0 work breakdown

Scope: research, licensing, packaging and safety proofs only (spec section 15, Phase 0).
No provider writes, no remote creation, no publishing. Integration branch: `phase-0`
(worktree `.worktrees/phase-0`), branched from `master` (ADR-0001).

Credentials in use: **none**. All provider work is read-only research plus local mocks.
Sandbox mutation tests (GATE-001..005) stay pending until the owner supplies an
isolated AWS account / EKS cluster / GitHub org, allowlists and cleanup authorization.

## Workstreams (one worktree + branch each, branched from `phase-0`)

| WS | Branch / worktree | Owns (exclusive paths) | Req IDs | Agent | Depends on |
|---|---|---|---|---|---|
| A. OPA + Go guard spike | `p0-opa` | `internal/policy/**`, `internal/guard/**`, `policies/**`, `schemas/policy-*.json`, `docs/adr/0002-*` | OPA-001..003, TF-001, GATE-006, T-01, T-02, T-24, T-29, T-31 | Opus | bootstrap |
| B. Web UI dual build | `p0-webui` | `apps/web/**`, `internal/webui/**`, `cmd/leasegate/uimode*.go`, `cmd/leasegate/serve*.go`, `scripts/stage-web-embed.sh`, `docs/adr/0003-*` | 11.1, REL-001 | Sonnet | bootstrap |
| C. River OSS + Postgres | `p0-river` | `internal/jobs/**`, `tests/integration/river/**`, `docs/adr/0004-*` | CORE-006, OPS-001, S8 | Sonnet | bootstrap |
| D. Dex / OIDC mock | `p0-auth` | `internal/auth/**`, `tests/fixtures/dex/**`, `deploy/examples/dex/**`, `docs/adr/0005-*` | ID-001, ID-002, GATE-005 (mock part) | Sonnet | bootstrap |
| E. Provider capability matrix | `p0-providers` | `docs/provider-capability-matrix.md`, `docs/terraform-ownership.md`, `docs/grant-ownership.md`, `tests/sandbox/README.md` | IAM-*, EKS-*, GH-*, GATE-001..004 | Opus | none |
| F. Reference repo comparison | `p0-reference` | `docs/reference-comparison.md` | REL-001, 12.4 | Sonnet | none |
| G. Release proof (wave 2) | `p0-release` | `.goreleaser.yaml`, `deploy/docker/**`, `deploy/helm/**`, `docs/adr/0006-*` | REL-001, REL-002, 12.2 | Sonnet | A, B merged |
| H. License risk matrix (wave 2) | `p0-license` | `docs/license-risk-matrix.md`, `THIRD_PARTY_NOTICES.md` (draft) | 12.3 | Sonnet | A-D merged (real lockfiles) |

Orchestrator owns: `go.mod`/`go.sum` merges, `tools/`, `Makefile`, `.gitignore`,
`cmd/leasegate/main.go`, `docs/requirements.md`, `docs/validation-log.md`,
`docs/phase-reports/phase-0.md`, `docs/adr/0001-*`, integration and Codex review.

## Independent evidence per workstream

- A: `go test -race ./internal/policy/... ./internal/guard/...`, `opa check --strict`, `opa test`, `regal lint` exit codes; allow-all policy still blocked by TF guard.
- B: `npm ci && npm run build:embedded && npm run build:standalone`; `go build -tags embedded_ui` and headless build; Go test proving SPA served only in embedded, `/api` never shadowed, identical `/api/v1` responses.
- C: Postgres in throwaway Docker container; test durable insert, crash/retry, overdue detection without River Pro; OSS-vs-Pro feature table.
- D: mock OIDC issuer test (issuer/aud/nonce/exp/hd validation, fail closed); Dex Google connector config validated with `dex` image `--dry-run` or config parse where possible.
- E/F/H: documents with primary-source links and explicit "visible / not inspectable" markers.
- G: `goreleaser check`, `goreleaser release --snapshot --clean --skip=sign,publish`, `helm lint`/`template` both modes, `docker build` no push; same SHA + policy digest across artifacts.

## Go / no-go checklist (Phase 0 exit)

- [ ] ADRs: branch, OPA API choice, UI modes, jobs/River, Dex, release/BSL
- [ ] OPA + Go guard spike green incl. allow-all bypass test
- [ ] Both UI modes build without secrets; parity test green
- [ ] River OSS durable/retry/overdue path demonstrated; Pro gaps listed
- [ ] Mock OIDC fail-closed tests green; Dex constraints documented
- [ ] GoReleaser snapshot both IDs + checksum; images/chart validated, nothing pushed
- [ ] Every provider operation classified supported / unsafe / unverified
- [ ] License risk matrix from real lockfiles; BSL params flagged for owner approval
- [ ] Phase report with exact commands + exit codes
- [ ] Codex peer review done or explicitly pending
- [ ] Sandbox mutation gates (GATE-001..005) explicitly PENDING owner authorization
