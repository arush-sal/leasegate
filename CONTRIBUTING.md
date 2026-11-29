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

Run workflows locally with [act](https://github.com/nektos/act) before pushing (GitHub Actions minutes are metered):

```sh
make act                          # test, security, build, docs, codeql in turn (release.yml is GitHub-only)
make act-test                     # one workflow (.github/workflows/test.yml)
make act-test ACT_ARGS='-j lint'  # one job
ACT_EVENT=pull_request make act-security
```

`scripts/act.sh` runs act (pinned in `tools/act/go.mod`) on a throwaway clone of `HEAD`, so commit first. The runner image
`catthehacker/ubuntu:act-latest` is pinned by digest and kept after runs; job containers and volumes are removed.
`GITHUB_TOKEN` comes from `gh auth token` through the environment and is never written to disk; other secrets go in an
untracked `.secrets` file (git-ignored). Steps that depend on repository variables (`CODEQL_ENABLED`, `PAGES_ENABLED`,
`ATTESTATIONS_ENABLED`) skip under act. GitHub-only: CodeQL upload, Pages deploy, artifact attestations and everything in
`release.yml` (GHCR push, keyless cosign signing with the Actions OIDC token, GitHub release).

## Local-only files

`AGENTS.md` and `CLAUDE.md` are owner-local, git-excluded and never committed. Conventions belong in this file.
