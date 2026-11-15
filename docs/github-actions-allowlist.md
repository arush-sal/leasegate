# GitHub Actions allow-list

Repository Actions policy (applied by the owner when the repository exists; nothing here has been applied, there is no remote):

| Setting | Value |
|---|---|
| Actions permissions | `allowed_actions=selected` ("Allow arush-sal, and select non-arush-sal, actions and reusable workflows") |
| Allow actions created by GitHub | on |
| Allow Marketplace verified creators | off |
| Default workflow permissions | read-only |
| Actions can approve pull requests | off |

## Third-party allow-list (patterns)

Exactly the eight reference patterns (`docs/reference-comparison.md` section 3), including the one nested action.
`scripts/lint-workflows.sh` fails if a workflow uses a third-party action whose pattern is not listed here.

| Pattern | Used by | Notes |
|---|---|---|
| `aquasecurity/trivy-action@*` | `security.yml` | filesystem scan |
| `aquasecurity/setup-trivy@*` | nested in `trivy-action` | composite action; `actions/cache` inside it is GitHub-owned |
| `zizmorcore/zizmor-action@*` | `security.yml` | `advanced-security: false`, so its nested `upload-sarif` (GitHub-owned) does not run |
| `sigstore/cosign-installer@*` | `release.yml` | installs pinned cosign |
| `golangci/golangci-lint-action@*` | unused | golangci-lint runs through `make lint` (go tool); kept for parity |
| `goreleaser/goreleaser-action@*` | unused | GoReleaser runs as a pinned Go tool; kept for parity |
| `anchore/sbom-action/download-syft@*` | unused | syft is the `tools/go.mod` pin via `tools/goreleaser/bin/syft`; kept for parity |
| `google/osv-scanner-action/osv-scanner-action@*` | unused | `make security` runs the pinned osv-scanner module; kept for parity |

GitHub-owned actions in use (no entry needed): `actions/checkout`, `actions/setup-go`, `actions/setup-node`,
`actions/upload-artifact`, `actions/upload-pages-artifact`, `actions/deploy-pages`, `actions/attest-build-provenance`
(nested `actions/attest`), `github/codeql-action/{init,analyze}`.

Everything else is installed by pinned version with checksum verification (Hugo in `docs.yml`) or comes from the runner
image (Docker, Helm). Helm and Docker login are plain shell steps; no `azure/setup-helm`, `docker/*` or OPA/Regal actions.
Adding a third-party action means adding its pattern here (and any nested third-party action) in the same change.

## Release signing

`release.yml` `verify-tag` fails closed unless `.github/release-signing-keys.asc` (ASCII-armored GPG public keys of the
release signers) exists and `git verify-tag` passes against a keyring containing only those keys. The tag must also be
annotated and its commit an ancestor of `origin/master`. The owner must commit the key file before the first release;
it is intentionally absent until then, so the workflow refuses to publish.
The key file is the release trust root, so `.github/CODEOWNERS` requires owner review for it. The workflow also rejects a
signed tag object replayed under another name (embedded tag name must equal the ref) or one not peeling to the pushed SHA.

**Release blocker:** the `actions/download-artifact` pin (v8.0.2, `9000827c...`) has not been verified online.
Before the first tag, verify that the SHA belongs to the stated tag in the upstream repository (not a fork).
More generally, before the first release, confirm every pinned SHA belongs to its stated tag (notably `actions/download-artifact` v8.0.2,
copied from another local repo) by running `zizmor` online (impostor-commit and ref-confusion audits) and record the result here.

The `build` job (read-only, runs `npm ci`) uploads the web bundles; `publish` (the only job with write tokens) downloads
them and never runs npm. `actions/download-artifact` is GitHub-owned, so it needs no allow-list entry.

## Logo

The logo stays SVG (`.github/assets/logo.svg`, referenced by `README.md`). No pinned SVG-to-PNG converter is vendored
(`go.mod` tool directives carry none), so no PNG variant is generated. Gap: social-preview PNG must be exported by hand.
