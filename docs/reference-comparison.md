# Reference repository comparison (Phase 0, workstream F)

Reference: `arush-sal/gt7-telemetry-collector` (default branch `master`), read via read-only `gh api` GETs on 2026-11-15.
LeaseGate default branch is `master` (ADR-0001 overrides the spec's `main`); every `main` in the spec's 12.x tables reads as `master`.

## 1. Per-file inventory and adaptation

| File | What is there (key settings) | Adapt for LeaseGate | Drop (GT7-specific) |
|---|---|---|---|
| `README.md` (20 KB) | Centered div: linked logo `.github/assets/logo.webp` 200x200, h1, tagline. 7 badges: Go 1.27 (shields, links go.mod), Tests, Security, Release, Hugo Docs (workflow badges), License BSL 1.1 (shields), Go Reference (shields). Nav link row (Documentation, Install, Quick start, How it works, Packages, ..., FAQ, License). Sections: Install, Verify a release, Quick start, Use as a library, How it works, Packages, Flags, Raw dumps, Transports, Browser streaming, FAQ, License | Add badges: container package (GHCR), Helm chart. Badge "License: BUSL-1.1". Sections per spec 11.2: Architecture, Security, Build modes, Components, Configuration, Contributing. Install must cover binaries, GHCR images, OCI chart, SBOMs, cosign + `gh attestation verify`. Original logo/art | PS5/GT7 text, pcap, transports, browser streaming, RTPS wording, collector logo |
| `LICENSE` | Business Source License 1.1 (MariaDB template header) | Keep BUSL-1.1 text, fill LeaseGate parameters (Licensor, Licensed Work, Additional Use Grant: None, Change Date/License) per spec 12.3 | GT7 parameters |
| `docs/hugo.yaml` | `baseURL` Pages URL; `module.hugoVersion` extended, min `0.169.0`; import `github.com/imfing/hextra`; goldmark `unsafe: true`; highlight `noClasses: false`; menu: Documentation, Releases, Search (type search), GitHub (icon); params: navbar logo `images/logo.webp` 36x36, footer copyright+poweredBy, search flexsearch, theme default system + toggle, `editURL.base` = `.../edit/master/docs/content` | `baseURL: https://arush-sal.github.io/leasegate/`; editURL base `/edit/master/docs/content`; add API reference, Security, Runbooks menu entries; original logo | description text, title, hero image |
| `docs/go.mod` | `module .../docs`, `go 1.27.4`, `require github.com/imfing/hextra v0.13.0 // indirect` | Module `github.com/arush-sal/leasegate/docs`; Hextra latest at adoption (verify > v0.13.0); Go version = repo toolchain | none |
| `docs/content/_index.md` | `layout: hextra-home`; hero-container with hero-badge (links to releases/latest), hero-headline, features grid | Branded hero (tagline "Time-bound access. Verified control."), feature cards for policy/OPA, audit, revocation | GT7 copy and hero.svg |
| `docs/content/docs/*` | `_index.md, browser-streaming, cli, contributing, install, library, protocol, raw-dumps, security, transports` (.md) | Keep: `_index, install, cli, security, contributing`. Add: architecture, API reference, setup, policy (OPA), operator runbooks, release verification, UI modes | browser-streaming, library, protocol, raw-dumps, transports |
| `.github/workflows/test.yml` | name Tests; on push/PR `master` + `workflow_call` (input `cache` bool default true); top-level `permissions: contents: read`; concurrency cancel only on PR; 1 job `test` (30 min, contents: read): checkout (`persist-credentials: false`), setup-go (`go-version-file: go.mod`, cache toggled by input), golangci-lint-action `version: v2.15.0` `--timeout=5m`, `go vet ./...`, `go test -race -covermode=atomic -coverprofile`, coverage html, upload-artifact (30 days) | Split into jobs: go, sqlc+goose (Postgres service container), OPA/Regal, web (setup-node, `npm ci`, tsc, eslint, unit), OpenAPI lint, River integration, dual UI build, Helm lint/template, Playwright E2E. Keep `workflow_call` + `cache` input so release passes `cache: false` | none |
| `.github/workflows/security.yml` | on PR/push `master`, cron `17 4 * * 1`, `workflow_call` (cache input), dispatch; `permissions: contents: read`; env `TRIVY_SKIP_VERSION_CHECK`; jobs: trivy-filesystem matrix (application `vuln,secret` skip `.github,.git`; github-actions `.github/workflows` `secret`), HIGH,CRITICAL, exit-code 1, trivy `v0.76.2`; zizmor `1.32.0` `min-severity: high` `advanced-security: false`; govulncheck `go install ...@v1.9.0`; osv-scanner action `--lockfile=go.mod --lockfile=docs/go.mod` (plain action, not reusable workflow, to stay read-only) | Add Trivy config + image scan (release), OSV for `apps/web/package-lock.json`, license inventory + suspicious-license check, npm audit equivalent; keep least-privilege | none |
| `.github/workflows/build.yml` | on push `master` + dispatch; read-only; concurrency cancel; job `snapshot` (30 min): checkout `fetch-depth: 0`, setup-go (cache true, with `zizmor: ignore[cache-poisoning]` comment), download-syft `syft-version v1.57.1`, goreleaser-action `version: v2.20.2` `release --snapshot --clean --skip=sign,publish`, upload-artifact `dist` retention 1 day | Add Node setup + both Vite builds + asset staging before GoReleaser; docker buildx/QEMU for image dry run (no push); `helm package`; multiple SBOMs | none |
| `.github/workflows/release.yml` | on tag `v*`; read-only default; concurrency no-cancel; jobs: `verify-tag` (regex `^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$`, `git merge-base --is-ancestor $GITHUB_SHA origin/master`), `security` and `test` (`uses: ./.github/workflows/{security,test}.yml`, `cache: false`), `goreleaser` (needs both; perms contents/id-token/attestations: write; setup-go cache false; cosign-installer `cosign-release: v3.1.4`; download-syft v1.57.1; goreleaser v2.20.2 `release --clean`; `actions/attest-build-provenance` subjects `dist/*.tar.gz dist/*.zip dist/checksums.txt dist/*.spdx.json`) | Same gating. Add: tag-signature verification, `packages: write` only in publish job, GHCR login + multiarch push, Trivy image scan, `cosign sign` by digest, Helm push to `oci://ghcr.io/arush-sal/charts` + sign, attest images/chart (digest subjects), `release-manifest.json`, post-publish smoke test. Draft release / guarded publication | tag regex stays; `master` ancestry stays |
| `.github/workflows/docs.yml` | on push `master` paths `docs/**` + the workflow, dispatch; read-only; jobs `build` (setup-go from `docs/go.mod`, Hugo extended `0.169.0` installed by curl with sha256 checksum verification, `hugo --gc --minify --source docs`, `upload-pages-artifact` path `docs/public`) and `deploy` (`if ref == refs/heads/master`, `pages: write` + `id-token: write` only here, environment `github-pages`, `deploy-pages`) | Add link/smoke check on built site; same two-job shape | none |
| `.github/workflows/codeql.yml` | on PR/push `master`, cron `41 4 * * 1`, dispatch; own workflow so `security-events: write` never reaches release; job `if` skips fork PRs; setup-go; `codeql-action/init` `languages: go` `build-mode: manual`; `go build ./...`; `analyze` category `/language:go`. Repo has code-scanning default setup `not-configured` (advanced setup via this workflow) | Languages `go` + `javascript-typescript` (matrix, or `build-mode: none` for JS); keep isolation | none |
| `.goreleaser.yaml` | `version: 2`; `project_name`; `before.hooks`; `builds` (id, main, binary, `CGO_ENABLED=0`, `-trimpath`, ldflags `-s -w -X main.version/commit/date`, goos linux/darwin/windows, goarch amd64/arm64); `archives` (`formats: [tar.gz]`, `format_overrides` windows `formats: [zip]`, files LICENSE README.md, name_template); `checksum` (sha256, `checksums.txt`); `sboms` (id archive, `artifacts: archive`, `cmd: syft`, `documents ${artifact}.spdx.json`, args spdx-json); `signs` x3 (archive, checksum, sbom; cosign `sign-blob --yes --bundle=${signature}`, `signature: ${artifact}.sigstore.json`, `output: true`); `changelog` (use git, groups feat/fix/other, excludes docs/test/chore/ci); `release.github`, `prerelease: auto`, header/footer with cosign `verify-blob` + `gh attestation verify` text. No docker, no nfpm, no brews | Two builds `leasegate-embedded` (`-tags embedded_ui`) and `leasegate-headless`; two archive sets (names per spec 12.2); extra archive for `leasegate-web` (use `archives` with `builds: []`/`meta: true` or a `release.extra_files` - verify); SBOM entries for archives, images, web bundle, chart (extra CI step for chart); add `dockers_v2` (see section 5); `release-manifest.json` via extra_files | project name, ldflags paths, release owner/name text |
| `.golangci.yml` | `version: "2"`; `run.timeout 3m`; `default: standard`; enable `misspell`, `revive` (rule `exported` with `checkPrivateReceivers`) | Keep; add `gosec`/`bodyclose`/`sqlclosecheck` candidates; revisit after code exists | none |
| `.github/dependabot.yml` | `version: 2`; `github-actions` `/` weekly, `cooldown.default-days: 7`, group `actions: ["*"]`; `gomod` directories `/` and `/docs` weekly, cooldown 7, group `go-modules` | Add `npm` `/apps/web` (+ docs if any), `docker` (Dockerfile base digests), keep cooldown | none |
| `go.mod` | `go 1.27.4` (no `toolchain` line); 11 direct deps incl. grpc, protobuf, zap, afero, pflag | LeaseGate: pin Go at latest at scaffold, `go-version-file: go.mod`; River, pgx, goose, sqlc, OPA | all GT7 deps |
| `CODEOWNERS` | Not present (404 at root and `.github/`) | Add per spec 12.4: `/internal/guard/ /internal/policy/ /policies/ /internal/providers/ /deploy/ .github/workflows/ .goreleaser.yaml` | n/a |
| Other root files | `.gitignore, buf.yaml, buf.gen.yaml, cmd/ gen/ ...` (Go packages), `.github/assets/` | `Makefile` (spec 11.3), `.github/assets/logo.webp` | buf/proto files |

Reference workflow names and trigger summary: `test.yml` (Tests), `security.yml` (Security), `build.yml` (Build), `release.yml` (Release), `docs.yml` (Deploy Documentation), `codeql.yml` (CodeQL). Every `uses:` is full-SHA pinned with a `# vX.Y.Z` comment; every checkout uses `persist-credentials: false`; each job re-declares `permissions`.

## 2. Third-party action inventory (reference, pinned)

All SHAs verified against workflow files. "Latest" from `gh api repos/<owner>/<repo>/releases/latest` (codeql-action: tags list, as releases/latest returns a bundle tag).

| Action (owner/repo[/path]@sha) | Pinned | Latest | Used in | Owner class |
|---|---|---|---|---|
| `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | v7.0.1 | v7.0.1 | all | GitHub |
| `actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e` | v7.0.0 | v7.0.0 | test, security, build, release, docs, codeql | GitHub |
| `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` | v7.0.2 | v7.0.2 | test, build | GitHub |
| `actions/upload-pages-artifact@fc324d3547104276b827a68afc52ff2a11cc49c9` | v5.0.0 | v5.0.0 | docs | GitHub |
| `actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346` | v5.0.1 | v5.0.1 | docs | GitHub |
| `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8` | v4.2.2 | v4.2.2 | release | GitHub |
| `github/codeql-action/init@33d7b85da1a04171e211befe2c739303b9a4c066` | v4.39.3 | v4.39.3 (tag) | codeql | GitHub |
| `github/codeql-action/analyze@33d7b85da1a04171e211befe2c739303b9a4c066` | v4.39.3 | v4.39.3 (tag) | codeql | GitHub |
| `golangci/golangci-lint-action@ba0d7d2ec06a0ea1cb5fa41b2e4a3ab91d21278a` | v9.3.0 | v9.3.0 | test | third-party |
| `goreleaser/goreleaser-action@a4f02ab5355a589de60d917a659ce617ed19b3de` | v7.3.0 | v7.3.0 | build, release | third-party |
| `sigstore/cosign-installer@756fe2d284c7292c4e9b62c8a28f1e5629c59532` | v4.1.3 | v4.1.3 | release | third-party |
| `anchore/sbom-action/download-syft@66cbf4bc1f1c0d2edc94016e65bc221b6bb0ad6c` | v0.24.3 | v0.24.3 | build, release | third-party |
| `aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25` | v0.36.0 | v0.36.0 | security | third-party |
| `zizmorcore/zizmor-action@45d7276c9ca790aabd705e31ca99c6185c3e76dd` | v0.8.1 | v0.8.1 | security | third-party |
| `google/osv-scanner-action/osv-scanner-action@32d3cd482bdadfb38b186c0ad1b031902d55d932` | v2.7.1 | v2.7.1 | security | third-party |

Result: all 14 pinned versions are the latest releases as of 2026-11-15; nothing to bump.

Tool versions pinned via action inputs / env (not actions): goreleaser `v2.20.2`, syft `v1.57.1`, cosign `v3.1.4`, trivy `v0.76.2`, zizmor `1.32.0`, golangci-lint `v2.15.0`, govulncheck `v1.9.0`, Hugo extended `0.169.0` (curl + sha256), Hextra `v0.13.0`, Go `1.27.4`. Not independently checked against latest here (only actions were).

### Nested actions in composites (inspected `action.yml` at the pinned SHA)

| Composite | Nested `uses:` | Needs allow-list? |
|---|---|---|
| `aquasecurity/trivy-action` v0.36.0 | `aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514` (v0.2.6; latest v0.3.1), `actions/cache@27d5ce7f...` (v5.0.5) | YES `aquasecurity/setup-trivy@*`; cache is GitHub-owned |
| `zizmorcore/zizmor-action` v0.8.1 | `github/codeql-action/upload-sarif@9b325408...` (v4.39.1) | No (GitHub-owned); only run when `advanced-security: true` |
| `actions/attest-build-provenance` v4.2.2 | `actions/attest@508db95d...` (v4.2.1); | No (GitHub-owned) |
| `actions/upload-pages-artifact` v5.0.0 | `actions/upload-artifact@bbbca2dd...` (v7.0.0) | No (GitHub-owned) |
| `sigstore/cosign-installer` | none (shell steps only) | No |
| `golangci-lint-action`, `goreleaser-action`, `sbom-action/download-syft`, `deploy-pages`, `codeql-action/*` | JS (`node24`), no nested actions | No |
| `google/osv-scanner-action/osv-scanner-action` | `using: docker` (pulls an image at run time, not an action) | No action entry; image pull is an egress/supply-chain point |

Note: the reference pins composites' nested actions by the composite's own SHA, so nested versions lag latest; Dependabot bumps the outer action.

## 3. Reference Actions allow-list (live) and LeaseGate target

Reference live `actions/permissions/selected-actions`: `github_owned_allowed: true`, `verified_allowed: false`, `patterns_allowed`:

| Pattern |
|---|
| `aquasecurity/trivy-action@*` |
| `aquasecurity/setup-trivy@*` (nested) |
| `zizmorcore/zizmor-action@*` |
| `golangci/golangci-lint-action@*` |
| `goreleaser/goreleaser-action@*` |
| `sigstore/cosign-installer@*` |
| `anchore/sbom-action/download-syft@*` |
| `google/osv-scanner-action/osv-scanner-action@*` |

LeaseGate Phase 0 minimum allow-list = the 8 patterns above (identical; matches user policy `allowed_actions=selected`, GitHub-created on, Marketplace verified OFF). Reference live `actions/permissions`: `enabled: true`, `allowed_actions: selected`, `sha_pinning_required: false` (LeaseGate may set true). Reference workflow perms: `default_workflow_permissions: read`, `can_approve_pull_request_reviews: false` (matches policy).

Likely additions when LeaseGate jobs are written (NOT in reference; verify each, add only when used, pin by SHA, and inspect nested actions):

| Candidate | Purpose | Class |
|---|---|---|
| `actions/setup-node`, `actions/cache`, `actions/attest` | npm, caches, attest | GitHub (no entry needed) |
| `docker/setup-qemu-action`, `docker/setup-buildx-action`, `docker/login-action` | multiarch images to GHCR (skip if `dockers_v2` + plain `docker` CLI suffice) | third-party, entries needed |
| `azure/setup-helm` | Helm lint/package/push (or install via pinned curl + checksum like Hugo) | third-party |
| `open-policy-agent/setup-opa` | `opa check/test` (or pinned curl) | third-party |
| `StyraInc/setup-regal` | Regal lint (or pinned curl) | third-party |
| `sigstore/cosign-installer` | already allowed | - |

Prefer pinned-checksum curl installs (as docs.yml does for Hugo) over new third-party actions to keep the allow-list at 8.

## 4. Repo settings: inspected vs not

| Endpoint (`repos/arush-sal/gt7-telemetry-collector/...`) | Result | Finding |
|---|---|---|
| (repo root) | 200 | default branch `master`; description, homepage `https://arush-sal.github.io/gt7-telemetry-collector/`; has_issues true, wiki false, discussions false, pages true; squash/merge/rebase all allowed; delete_branch_on_merge false; license SPDX `NOASSERTION` (BUSL not detected by GitHub) |
| `/actions/permissions` | 200 | enabled, `allowed_actions: selected`, `sha_pinning_required: false` |
| `/actions/permissions/selected-actions` | 200 | see section 3 |
| `/actions/permissions/workflow` | 200 | read; cannot approve PRs |
| `/branches/master/protection` | 404 "Branch not protected" | classic branch protection NOT used (this is an answer, not an access failure) |
| `/rulesets` | 200 (list) | `protect-master` (branch, active, include `refs/heads/master`, rules: `deletion`, `non_fast_forward`; no required PR/checks) and `immutable-release-tags` (tag, active, include `refs/tags/v*`, rules: `deletion`, `non_fast_forward`, `update`) |
| `/rulesets/<id>` (x2) | 200 | detail as above |
| `/topics` | 200 | golang, gran-turismo-7, grpc, gt7, pcap, playstation-5, protobuf, racing-telemetry, sim-racing, telemetry |
| `/pages` | 200 | `build_type: workflow`, source master `/`, https enforced |
| `/code-scanning/default-setup` | 200 | `not-configured` (CodeQL via workflow only) |
| `/vulnerability-alerts` | 204/empty (no body) | alerts enabled (inferred, exit status not shown) - treat as unverified |
| `/contents/CODEOWNERS`, `/.github/CODEOWNERS` | 404 | not present |
| Not attempted / not inspectable | - | secret scanning and push protection state, Dependabot security updates, environment protection rules (`github-pages`), tag-signature requirement, GHCR package settings, org-level rules, collaborator/team permissions (need admin; may 403) |

Differences to note for LeaseGate: reference `protect-master` ruleset does NOT require PRs, reviews or status checks (spec 12.4 wants those); reference tag ruleset `immutable-release-tags` is worth copying exactly (deletion + non_fast_forward + update on `refs/tags/v*`). The spec statement "repo admin settings were not directly read" is now superseded by the above. No writes were made.

## 5. Adaptation checklist for LeaseGate (priority order)

| # | Note |
|---|---|
| 1 | Default branch `master` per ADR-0001: keep every `branches: [master]`, `refs/heads/master`, `origin/master` ancestry check and Hugo editURL as in the reference; do not translate to `main`. |
| 2 | Keep the reusable-workflow pattern: `test.yml` and `security.yml` expose `workflow_call` with a `cache` input; `release.yml` passes `cache: false`; CodeQL stays a separate workflow (`security-events: write` isolation). |
| 3 | Copy the least-privilege style: top-level `contents: read`, per-job `permissions`, `persist-credentials: false`, full-SHA pins with version comment, `timeout-minutes`, concurrency (cancel on PR only; never cancel release/docs). |
| 4 | Add jobs the reference lacks: npm (`npm ci`, tsc, eslint, unit, Playwright for embedded and standalone), OPA (`opa fmt/check --strict/test`, Regal), sqlc + Goose with Postgres service container, River integration, OpenAPI lint, Helm lint/template for both UI modes. |
| 5 | build.yml: stage Vite output before GoReleaser; snapshot with `--skip=sign,publish`; keep the `zizmor: ignore[cache-poisoning]` reasoning comment; extend to image dry-run and `helm package`. |
| 6 | GoReleaser v2: add builds `leasegate-embedded` (`-tags embedded_ui`) and `leasegate-headless`; two archive configs; per-archive SBOM stays (`sboms` + syft); keep three `signs` blocks and `.sigstore.json` naming; add web-bundle archive and `release-manifest.json`. Reference uses only `formats: [tar.gz]` / `format_overrides.formats` (v2 plural keys), not `format`. |
| 7 | VERIFY `dockers_v2` against the pinned GoReleaser v2.20.2 schema (`goreleaser check` on a scratch config) before use; the reference has no docker config, so there is nothing to copy. Fall back to `dockers` + `docker_manifests` or buildx steps if absent; sign images by digest with `cosign sign`, not `sign-blob`. |
| 8 | Release workflow: extend `goreleaser` job permissions only where needed (`packages: write` for GHCR/chart in an isolated publish job; keep `id-token` and `attestations` write); add Trivy image scan and digest attestations; Helm chart to `oci://ghcr.io/arush-sal/charts`; keep `verify-tag` regex and ancestry, add signed-tag verification. |
| 9 | Multiple SBOMs: reference emits only per-archive SPDX; add image, web bundle (npm) and chart SBOMs, include `dist/*.spdx.json` and digests in `attest-build-provenance` subjects; note subject lists there are globs over `dist/`. |
| 10 | Security: add OSV targets (`apps/web/package-lock.json`, `docs/go.mod`), license scan, Trivy config scan; Dependabot gains `npm` `/apps/web` and `docker`; keep 7-day cooldown and grouping. |
| 11 | Docs: same Hugo extended `0.169.0`-style checksum-verified curl install, Hextra module, two-job build/deploy with `pages: write` + `id-token: write` only in deploy; update `go.mod` of docs to latest Hextra (reference at v0.13.0). |
| 12 | Repo settings: replicate Actions policy (selected, GitHub-owned on, verified off, 8-pattern allow-list, workflow default read, no PR approval), the `immutable-release-tags` ruleset, and strengthen `protect-master` (require PR + checks) versus the reference; add CODEOWNERS (absent in reference). Topics/About per spec 12.4. |
| 13 | Drop GT7-specific: README text/badges content, proto/buf, pcap, transports, browser-streaming docs, collector logo and hero, GT7 topics. |

## 6. Caveats

| Item | Note |
|---|---|
| Tool versions | Only action versions were compared against latest; CLI tool pins (goreleaser v2.20.2 etc.) were not. Re-check at scaffold time (user policy: always latest). |
| `go 1.27.4` | Taken from reference go.mod verbatim; LeaseGate must resolve the real latest Go at scaffold. |
| Nested pins | Nested action SHAs are those inside the composites at the pinned commit; they change when the outer action is bumped. |
| `vulnerability-alerts` | Empty body, status not captured; unverified. |
