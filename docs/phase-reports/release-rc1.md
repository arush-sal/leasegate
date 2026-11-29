# Release v0.1.0-rc.1 (2026-11-29)

Repository made public, settings that need a public repository applied, Dependabot PRs resolved, and the first signed
pre-release cut and verified. Bring-up history: `docs/phase-reports/repo-bringup.md` (section 7 has the public settings).

## 1. Settings applied after going public

| Setting | Value |
|---|---|
| Visibility | public (pre-check: gitleaks over full history, only known false positives; owner-local files never committed) |
| Secret scanning, push protection | enabled |
| Private vulnerability reporting | enabled |
| Dependabot alerts, security updates | enabled |
| Ruleset `master` | no deletion, no force-push, signed commits, 12 required checks (Tests, Build `snapshot`, Security); merge commits allowed; admin bypass |
| Ruleset `release-tags` (`v*`) | creation, update, deletion restricted; signed commits; admin bypass |
| Pages | `build_type=workflow`, <https://arush-sal.github.io/leasegate/> (HTTP 200) |
| Variables | `CODEQL_ENABLED`, `PAGES_ENABLED`, `ATTESTATIONS_ENABLED` = `true` |
| Actions allow-list | unchanged (4 third-party patterns) |
| GHCR packages | `leasegate`, `leasegate-web`, `charts/leasegate`: public, linked to the repository (inherited on first publish; no manual change needed) |

## 2. Dependabot

All four PRs were applied in one signed commit `1d99716` (merged as `f38ffbc`) together with every other outdated pin:

| PR | Content | Outcome |
|---|---|---|
| #1 | distroless static-debian13 `8ce6dd87` | applied; auto-closed |
| #2 | setup-go v7.1.0, codeql-action v4.39.4 | applied (codeql-action taken to v4.39.5; cosign-installer v4.1.4 and zizmor-action v0.9.2 added); SHAs verified against peeled upstream tags; no new third-party or nested action; auto-closed |
| #3 | npm group (9) | applied except TypeScript 7.0.2: `typescript-eslint` 8.74.0 peers `typescript <6.1.0`, so TypeScript stays 6.0.3; auto-closed |
| #4 | aws-sdk-go-v2 config/iam | superseded by newer versions (config v1.33.23, iam v1.68.2); closed with a comment |

Also bumped: cosign v3.1.6, zizmor 1.33.1, Hugo 0.170.1, Helm v3.22.1 (act), postgres 18.7 digest refresh, busybox 1.38.0,
Traefik v3.8.0 / chart 43.0.0 (`make test-kind` green), Go modules (root and tool modules), all npm packages.
`build.yml` now also runs on pull requests (its `snapshot` job is a required check). `release.yml` attests the three
images by digest. `make act` runs the five push workflows one at a time (parallel runs raced on the act toolcache).

Small fix: the residual-exposure note shows the numeric bound for both kinds (`up to 12h`), TDD in vitest.

## 3. CI

Local first: `make check-generated lint lint-workflows test test-policy test-integration test-e2e security build test-kind`
and act for Tests (all 7 jobs), Security (4), Build `snapshot`, Docs `build`; CodeQL skipped under act. One push of master.

| Workflow on `f38ffbc` | Run | Result |
|---|---|---|
| Tests | 46271744346 | success |
| Build | 46271744361 | success |
| Security | 46271744331 | success |
| CodeQL | 46271744439 | success (first CodeQL run) |
| Deploy Documentation | 46271744348 | success (Pages deployed) |
| Release (tag `v0.1.0-rc.1`) | 46272736419 | success (verify-tag, test, security, build, publish) |

## 4. Release verification

Tag `v0.1.0-rc.1`: annotated, GPG-signed by `71C05F21AB93A5C529F38C54219BFC0B338968AB`, on `f38ffbc` (master HEAD).
Pre-release: 58 assets (both binaries for linux/darwin/windows x amd64/arm64, web bundle, chart, `checksums.txt`,
SPDX SBOM per archive and for the chart, a Sigstore bundle for every file). Commands: `docs/content/docs/release-verification.md`.

| Check | Result |
|---|---|
| `sha256sum --ignore-missing -c checksums.txt` (linux/amd64, darwin/arm64 archives + SBOMs) | OK |
| `cosign verify-blob` checksums.txt, linux/amd64 archive, its SBOM, chart `.tgz` (identity = `release.yml@refs/tags/v0.1.0-rc.1`) | Verified OK x4 |
| `gh attestation verify` linux/amd64 + darwin/arm64 archives, checksums.txt, chart `.tgz` | verified x4 (signer `release.yml@refs/tags/v0.1.0-rc.1`) |
| `ghcr.io/arush-sal/leasegate:0.1.0-rc.1-embedded` `sha256:d670e8af...` | linux/amd64+arm64; cosign verified; attestation verified |
| `ghcr.io/arush-sal/leasegate:0.1.0-rc.1-headless` `sha256:9cbb71b3...` | linux/amd64+arm64; cosign verified; attestation verified |
| `ghcr.io/arush-sal/leasegate-web:0.1.0-rc.1` `sha256:d998ffae...` | linux/amd64+arm64; cosign verified; attestation verified |
| `oci://ghcr.io/arush-sal/charts/leasegate` 0.1.0-rc.1 `sha256:b72442a3...` | `helm show chart` OK (appVersion 0.1.0-rc.1); cosign verified |
| Anonymous pull (logged out of ghcr.io) | image indexes and chart resolve |
| Pages | <https://arush-sal.github.io/leasegate/> 200, `docs/install-on-kubernetes/` 200 |

## 5. Gaps

- TypeScript 7 blocked until `typescript-eslint` supports it.
- PostgreSQL 19.0 and kindest/node v1.37.0 exist; test images stay on PostgreSQL 18.7 (the supported minimum, ADR-0008)
  and Kubernetes 1.36.1 (kind v0.33.0). Moving the floor is an owner decision.
- Tool modules `tools/goreleaser`, `tools/osv-scanner`, `tools/act`: tools at latest, indirect deps not blanket-bumped
  (it breaks their builds); `tools/go.mod` holds `go.yaml.in/yaml/v4` at rc.3 for actionlint v1.7.12.
- `GO-2026-6905` (blakesmith/ar, build-time only) still has no upstream fix; exception expires 2027-02-15.
- Under act, `test.yml` `test` (vitest) times out under host load when all jobs run at once; passes alone.
- Real-sandbox gates (AWS, EKS, GitHub, Slack, Jira, SMTP) still pending; social-preview PNG still manual.
