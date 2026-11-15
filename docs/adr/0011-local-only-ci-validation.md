# ADR-0011: CI is validated locally only

- Status: Accepted (owner decision, Phase 1)
- Requirements: REL-001
- Evidence: `.github/workflows/`, `scripts/lint-workflows.sh`, `docs/github-actions-allowlist.md`

## Decision

The repository has no GitHub remote and none is created or pushed. The six workflows (`test`, `security`, `build`,
`release`, `docs`, `codeql`) are therefore written and checked locally; they have never run on GitHub.
`make lint-workflows` runs `actionlint`, `zizmor --offline` (no finding of medium severity or higher) and assertions that every
non-local `uses:` is pinned to a 40-hex SHA with a version comment, every `make` target named in a workflow exists in the
Makefile, and every third-party action is in `docs/github-actions-allowlist.md`.

Workflows call `make` targets; the exceptions are tool setup, the Hugo install (pinned version, checksum verified), the
GHCR login and the GoReleaser publish (no publishing make target exists yet). Third-party actions stay within the reference
allow-list; tools are installed by pinned version rather than by adding new actions. Branch `master` is used everywhere (ADR-0001).

## Consequences

- Passing `make lint-workflows` shows the files are well formed and conservative, not that they work on a runner. The first run
  on a real remote may need fixes (runner image tools, Docker multi-arch, Pages and environment setup).
- The release workflow publishes nothing until a remote, an environment named `release` and repository settings
  (Actions policy from the allow-list doc, tag ruleset) are set up by the owner.
- Repository settings are documented, not applied.
