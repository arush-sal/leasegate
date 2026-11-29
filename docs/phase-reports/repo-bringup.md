# Repository bring-up (2026-11-29)

Repository: <https://github.com/arush-sal/leasegate> (created private 2026-11-29; **public** since 2026-11-29 by the owner's
authorization, section 7). Sections 1-6 describe the private bring-up; section 4's limits are lifted by section 7.

## 1. Pre-push checks

- `git ls-files` contains none of `AGENTS.md`, `CLAUDE.md`, `CODEX_CLAUDE_KICKOFF.md`, `leasegate-implementation-plan.md`
  (all four are in `.git/info/exclude`); no commit in history ever touched them.
- `gitleaks git` (217 commits) and `gitleaks dir`: 2 findings, both false positives: `COSIGN_YES=true` in
  `scripts/cosign-proof.sh` and the test fixture key `0123456789abcdef...` in `internal/config/config_test.go`.
- Grep of tracked files for private keys, `AKIA...`, `ghp_`, `xox[bp]-`, `sk-...`: no match.
- All 274 commits GPG-signed (`%G? = G`) by Arush Salil.

## 2. Repository settings applied

| Setting | Value |
|---|---|
| Visibility | private (public since section 7) |
| Description | Time-bound, policy-driven access requests and approvals for AWS IAM, Amazon EKS and GitHub. Built with Go, OPA, Dex and PostgreSQL. |
| Homepage | `https://arush-sal.github.io/leasegate/` |
| Topics | access-management, amazon-eks, aws-iam, dex, github, golang, helm, just-in-time-access, kubernetes, opa, rego, security, self-hosted |
| Default branch | `master`; wiki off; delete branch on merge on |
| Actions | `enabled=true`, `allowed_actions=selected`, `github_owned_allowed=true`, `verified_allowed=false` |
| `patterns_allowed` | `aquasecurity/trivy-action@*`, `aquasecurity/setup-trivy@*`, `zizmorcore/zizmor-action@*`, `sigstore/cosign-installer@*` |
| Workflow permissions | `default_workflow_permissions=read`, `can_approve_pull_request_reviews=false` |
| Environment `release` | deployment policy: custom, tag pattern `v*` only |
| Dependabot alerts | enabled (`PUT /vulnerability-alerts` 204) |
| Dependabot security updates | enabled (`automated-security-fixes`: enabled, not paused) |

The allow-list is exactly the third-party actions used, including nested ones (read from each action's `action.y*ml`
at the pinned SHA). The four unused "parity" patterns were dropped. Every `uses:` SHA was verified online against its
commented tag (tag objects peeled); `actions/download-artifact` v8.0.2 `9000827c...` included.

## 3. CI on master

| Commit | Tests | Build | Security | CodeQL | Docs |
|---|---|---|---|---|---|
| `cd6cfcf` (first push) | 46180995297 fail | 46180995309 fail | 46180995402 fail | 46180995482 fail | - |
| `38903d2` | 46182308144 fail (lint) | 46182308169 fail | 46182308249 **pass** | 46182308140 skipped | 46182308146 pass (deploy skipped) |
| `af61855` | 46183971659 **pass** | 46183971629 **pass** | 46183971607 **pass** | 46183971618 skipped (gated) | 46183971566 pass (deploy skipped) |

Fixes, each diagnosed from the run log:

1. `Makefile` `NVM` guard: the runner image ships nvm without the `.nvmrc` node, so `nvm use` failed and the guard
   reported `node v26.13.1 != v26.13.1`. `nvm use` is now best effort; the version comparison is the gate (TDD: a fake
   `NVM_DIR` whose `nvm` fails reproduced it; a fake `node v1.0.0` still fails).
2. Trivy misconfig flagged `tests/kind/*.yaml` (throwaway kind fixtures, never shipped): added to `skip-dirs`.
3. osv-scanner: `gorilla/websocket` GO-2026-6278 in `tools/goreleaser` (build-time only): bumped to the fixed commit.
4. CodeQL: private repos need GitHub Code Security; job gated on repository variable `CODEQL_ENABLED == 'true'`
   and given `actions: read` (needed on private repos).
5. Docs deploy gated on `PAGES_ENABLED == 'true'`; release provenance gated on `ATTESTATIONS_ENABLED == 'true'`.
6. `lint` job lacked zizmor: installs pinned `zizmor==1.32.0` (same as `security.yml`).
7. `build` job lacked cosign for `scripts/cosign-proof.sh`: `sigstore/cosign-installer` with cosign v3.1.4.

Release pipeline completed before any tag: `.github/release-signing-keys.asc` (owner key
`71C05F21AB93A5C529F38C54219BFC0B338968AB`), GoReleaser `docker_signs` (keyless, by digest), a docker-container buildx
builder for multi-arch push, and Helm chart publish (`oci://ghcr.io/arush-sal/charts`, signed by digest, package +
SPDX SBOM + cosign bundles attached to the release).

## 4. Not possible on a private repository on the Free plan (resolved: section 7)

| Feature | API result | Effect |
|---|---|---|
| Branch protection / rulesets (master, `v*` tags) | 403 "Upgrade to GitHub Pro or make this repository public" | master and tags unprotected; signed commits, required checks, force-push block not enforced |
| Secret scanning + push protection | 422 "Secret scanning is not available for this repository" | rely on local gitleaks |
| GitHub Pages | 422 "Your current plan does not support GitHub Pages for this repository" | docs build only; deploy gated |
| Code scanning (CodeQL) | needs GitHub Code Security | gated off |
| Artifact attestations | need GitHub Enterprise Cloud for private repos | gated off; cosign bundles still produced |

When the repository goes public (or the plan changes): set `CODEQL_ENABLED`, `PAGES_ENABLED`, `ATTESTATIONS_ENABLED`
to `true`, enable Pages (`build_type=workflow`) and secret scanning, and create the master and `v*` rulesets.

## 5. Release

**Not run.** The owner's GitHub Packages and Actions usage is blocked at account level (billing; included Actions
minutes exceeded). The owner directed: no `v0.1.0-rc.1` tag, nothing published to ghcr.io, no further pushes made only
to trigger runs. No tag, release, package or image exists on GitHub.

## 6. Local workflow runs with act

After the Actions budget was exhausted, every workflow is validated locally first (`make act`, `make act-<workflow>`,
`CONTRIBUTING.md`). act v0.2.99 (`tools/act/go.mod`), runner image
`catthehacker/ubuntu:act-latest@sha256:fc96e68f607a38291c8057b4280aeba5e7164994c7262c09b15dc81cd786f1f1`,
`--container-architecture linux/amd64`, `--network host`, a host-shared `TMPDIR`, no cache server.

act-specific changes (no effect on GitHub): `scripts/act.sh` (throwaway clone of HEAD, token from `gh auth token` via
env), `scripts/act-runner-deps.sh` (`if: env.ACT` only: Helm v3.21.4 sha256-pinned and `envsubst` for cosign-installer, both shipped by hosted runners),
`upload-artifact`/`upload-pages-artifact` skipped under act (`if: !env.ACT`; act's artifact server rejects the v7
protocol), `pipx` bin dir added to `GITHUB_PATH` for zizmor. act-tool deps bumped past GO-2026-6975/6974 (otel
1.47.0) and GO-2026-5932 (x/crypto fix commit).

Per-job local results are in `docs/validation-log.md`. GitHub-only: CodeQL analyze/upload, Pages deploy, artifact
attestations, artifact upload, and all of `release.yml` (tag event, GHCR push, keyless cosign via Actions OIDC,
GitHub release).

## 7. Public repository (2026-11-29)

Pre-public checks, re-run on all refs: `gitleaks git` (245 commits) and `gitleaks dir`: only the known false positives
(`COSIGN_YES=true`, the `0123456789abcdef...` test key, `edge_key: 'aws/beneficiary/policy'` in a UI test); a history grep
for private keys, `AKIA`, `ghp_`, `github_pat_`, `xox[bp]-`, `sk-` found nothing; `git log --all --name-only` never lists
`AGENTS.md`, `CLAUDE.md`, `CODEX_CLAUDE_KICKOFF.md` or `leasegate-implementation-plan.md`. Then
`gh repo edit --visibility public --accept-visibility-change-consequences`.

| Setting | Value |
|---|---|
| Visibility | public |
| Secret scanning, push protection | enabled |
| Dependabot alerts, security updates | enabled (unchanged) |
| Private vulnerability reporting | enabled |
| Ruleset `master` (id 28333612, branch `~DEFAULT_BRANCH`) | block deletion and force-push (`non_fast_forward`), require signed commits, required status checks (GitHub Actions app): `test`, `lint`, `policy`, `integration`, `e2e`, `dex`, `helm` (Tests), `snapshot` (Build), `security`, `trivy-application`, `trivy-github-actions`, `zizmor` (Security). Linear history not required (`--no-ff` merges). Bypass: repository admin (always), so the owner can push directly |
| Ruleset `release-tags` (id 28333613, tag `refs/tags/v*`) | restrict creation, update and deletion; require signed commits; bypass: repository admin |
| Pages | `build_type=workflow`, <https://arush-sal.github.io/leasegate/>, HTTPS enforced |
| Repository variables | `CODEQL_ENABLED=true`, `PAGES_ENABLED=true`, `ATTESTATIONS_ENABLED=true` |
| Actions allow-list | unchanged (`docs/github-actions-allowlist.md`) |

`build.yml` now also runs on `pull_request` to `master`, because `snapshot` is a required check and a check that never
runs on a pull request would block it. Public repositories get standard hosted runners at no cost.
