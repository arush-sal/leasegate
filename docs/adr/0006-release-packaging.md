# ADR-0006: Release packaging (GoReleaser v2, images, Helm, Makefile)

Status: Accepted (Phase 0 proof; nothing published or signed)

## Decisions

- **GoReleaser v2.20.2**, pinned as a Go tool in its own module (`tools/goreleaser`), run with
  `go tool -modfile=tools/goreleaser/go.mod goreleaser`. `golangci-lint` (v2.15.0) and `osv-scanner`
  live in their own modules (`tools/golangci-lint`, `tools/osv-scanner`) because adding them to
  `tools/go.mod` fails to build (MVS conflict on `gobwas/glob`).
- **Web assets are built by the Makefile / CI before GoReleaser** (`make build-web`: `npm ci`, both Vite builds,
  `scripts/stage-web-embed.sh`). The GoReleaser `before.hook` only re-stages and fails if the build is missing.
  Reason: Node setup differs between local (nvm) and CI (setup-node), and GoReleaser stays a pure Go packager.
- **Single policy digest source**: `scripts/policy-digest.sh`. Callers export `POLICY_DIGEST`; the config reads
  `{{ .Env.POLICY_DIGEST }}` so a missing value fails the build. ldflags set `main.version`, `main.commit`
  (`.FullCommit`), `main.policyDigest` for all three binaries.
- **Builds**: `leasegate-embedded` (tag `embedded_ui`), `leasegate-headless`, both linux/darwin/windows x amd64/arm64
  (all six combinations build with CGO off; no combination dropped). `leasegate-web` (linux only) is the static
  server used inside the web image.
- **Web bundle**: a `meta: true` archive `leasegate-web_<version>.tar.gz` whose `files` entry is the directory
  `apps/web/dist-standalone` with `dst: .` (index.html at archive root). Glob sources (`dir/**/*`) flatten directories and drop
  `index.html`; use the directory form.
- **Images** via `dockers_v2` (valid keys verified with `goreleaser check`): `ghcr.io/arush-sal/leasegate:<v>-embedded`,
  `...:<v>-headless`, `ghcr.io/arush-sal/leasegate-web:<v>`, platforms linux/amd64 + linux/arm64. All three use
  `gcr.io/distroless/static-debian13:nonroot` pinned by index digest (no shell, no package manager, no GPL packages;
  an alpine/nginx base was rejected for busybox/apk GPL source-offer obligations). The web image runs
  `cmd/leasegate-web`, a stdlib server that reuses `internal/httpserver` (CSP, cache, SPA fallback), so there is no second
  implementation of those rules. It answers only `/health/*` for probes (`StaticOnly`, ADR-0003); `/api` and `/auth` return the JSON 404. Labels: `org.opencontainers.image.{revision,version,source,licenses,title}`, `io.leasegate.policy-digest`.
- **Signing**: three `signs` blocks (archive, checksum, sbom: cosign `sign-blob --bundle`) exist and are skipped by `--skip=sign`.
  Images and chart are signed by OCI digest in CI with `cosign sign`; GoReleaser v2 does not do that here.
- **SBOMs**: `sboms` runs syft (SPDX JSON) on every archive through the PATH shim `tools/goreleaser/bin/syft`, which execs the syft
  pinned in `tools/go.mod`. Chart SBOM: `make sbom`. Image SBOMs are a CI step (buildx attestation / `syft scan`).
- **release-manifest.json** is generated after GoReleaser (it needs checksums and the chart package) by
  `scripts/release-manifest.sh` and uploaded by the publish job; it cannot be a GoReleaser `extra_files` input of the same run.
  The script fails if the worktree has modified or untracked files, `checksums.txt` does not verify (`sha256sum -c`), any binary or
  amd64 image `version` output (parsed by `key=value`) disagrees with HEAD, the release version or `scripts/policy-digest.sh`, an image
  label disagrees, the expected artifacts (3 archives/binaries sets, 6 images, 1 web archive, 1 chart) are missing, the web archive or
  staged embed differs from the Vite output, or the chart `appVersion` differs from the release version (`make build-chart` stamps it
  from `dist/metadata.json`). Each image name is resolved once to its local image ID, which must equal the digest GoReleaser recorded
  in `dist/artifacts.json` (a retagged or rebuilt image fails); inspect and `docker run` then use that ID, not the mutable tag. Each
  image entry records `executed`: true for amd64, and for arm64 only if `qemu-aarch64` binfmt is registered, otherwise false (labels
  and ID checked, never run). The web archive's sha256 must be listed in `checksums.txt`. The active `node --version` must equal
  `.nvmrc` (Make targets that build web or run the manifest fail otherwise) and the manifest records the actual node and npm versions.
  Make fails hard if `policy-digest.sh` or `git rev-parse` fail; `docker-local` is not implemented.
- **Helm chart** `deploy/helm/leasegate` 0.1.0: `frontend.mode` embedded|standalone, separate api/worker Deployments,
  `pre-install,pre-upgrade` migrate Job with its own hook ServiceAccount (weight -10, since regular resources do not exist yet
  during pre-install hooks), web Deployment only in standalone, Ingress path split in standalone,
  nonroot/readOnlyRootFilesystem/drop ALL, default-deny NetworkPolicy, per-mode `image.embedded.digest` / `image.headless.digest` override tag, DNS egress limited to `kube-system` kube-dns, secrets referenced only by name,
  `values.schema.json`. Env variable names (`LEASEGATE_*`) are provisional until Phase 1 defines config.
  Intended publication (NOT executed in Phase 0): `helm push leasegate-0.1.0.tgz oci://ghcr.io/arush-sal/charts`.
- No GitHub workflows in Phase 0.

## Pinned base images (refreshed 2026-11-29)

- `gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5`

## Not proven in Phase 0

A live `helm install` on a cluster (kind/k3d): hook ordering is covered by template assertions only (`scripts/chart-test.sh`).

Cosign signing and attestation, registry push, multi-arch manifest lists (snapshot builds one image per platform, loaded locally),
Trivy image scan, chart signing, and arm64 runtime execution (manifest `executed:false` on hosts without qemu binfmt).
