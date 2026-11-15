# Contributing

## Commits

- Every commit carries a DCO sign-off (`git commit -s`) and a GPG signature (`git commit -S`).
- Conventional commit subjects (`feat(scope): ...`, `fix:`, `docs:`, `ci:`, `build:`, `test:`); small logical commits.
- The default branch is `master`.

## Test first

Write the failing test, watch it fail, then implement. Never weaken a guard or loosen or delete an existing denial test to
get green. Guard and policy changes need a test for the denial path.

## Commands

Go commands are scoped because `apps/web/node_modules` contains Go files:

```sh
GOPKGS="./cmd/... ./internal/... ./policies/... ./migrations/..."
make setup test lint test-policy
make test-migrations test-integration   # Docker: PostgreSQL 18.7 by digest
make check-generated                    # sqlc and OpenAPI types must be committed
make lint-workflows docs
```

Do not run bare `go test ./...`. Dependencies and toolchains are kept at the latest version; new Go modules need a license
review (`docs/license-risk-matrix.md`, `THIRD_PARTY_NOTICES.md`).

## Phases and gates

Work is organized in phases with a plan under `docs/`. A phase ends when `make test lint test-policy test-integration
test-migrations` pass and the phase has been reviewed once. Work is split into workstreams that own disjoint files; a change
in a file you do not own is requested, not made. Planning and integration are done by an orchestrating agent that delegates to
subagents (hub and spoke); the orchestrator reviews and integrates.

## CI

Workflows call `make` targets and are validated locally with `make lint-workflows` (actionlint, zizmor offline, SHA-pin and
allow-list assertions). Actions are pinned by full SHA; a new third-party action must be added to
`docs/github-actions-allowlist.md` in the same change.

## Local-only files

`AGENTS.md` and `CLAUDE.md` are owner-local, git-excluded and never committed. Conventions belong in this file.
