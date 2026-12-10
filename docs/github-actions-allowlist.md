# GitHub Actions allow-list

Repository Actions policy, applied to `arush-sal/leasegate` on 2026-11-29 and re-verified unchanged after the repository
went public the same day (`docs/phase-reports/repo-bringup.md` section 7):

| Setting | Value |
|---|---|
| Actions permissions | `allowed_actions=selected` ("Allow arush-sal, and select non-arush-sal, actions and reusable workflows") |
| Allow actions created by GitHub | on |
| Allow Marketplace verified creators | off |
| Default workflow permissions | read-only |
| Actions can approve pull requests | off |

## Third-party allow-list (patterns)

Exactly the third-party actions the workflows use, including nested ones (no unused parity entries).
`scripts/lint-workflows.sh` fails if a workflow uses a third-party action whose pattern is not listed here.

| Pattern | Used by | Notes |
|---|---|---|
| `aquasecurity/trivy-action@*` | `security.yml` | filesystem scan |
| `aquasecurity/setup-trivy@*` | nested in `trivy-action` | composite action; its `actions/cache` and `actions/checkout` are GitHub-owned |
| `zizmorcore/zizmor-action@*` | `security.yml` | `advanced-security: false`, so its nested `upload-sarif` (GitHub-owned) does not run (re-read at v0.9.2) |
| `sigstore/cosign-installer@*` | `release.yml`, `build.yml` | installs pinned cosign; no nested actions (re-read at v4.1.4) |

GitHub-owned actions in use (no entry needed): `actions/checkout`, `actions/setup-go`, `actions/setup-node`,
`actions/upload-artifact`, `actions/upload-pages-artifact`, `actions/deploy-pages`, `actions/attest-build-provenance`
(nested `actions/attest`), `github/codeql-action/{init,analyze}`.

Everything else is installed by pinned version with checksum verification (Hugo in `docs.yml`) or comes from the runner
image (Docker, Helm). Helm and Docker login are plain shell steps; no `azure/setup-helm`, `docker/*` or OPA/Regal actions.
Adding a third-party action means adding its pattern here (and any nested third-party action) in the same change.

## Release signing

`release.yml` `verify-tag` fails closed unless `.github/release-signing-keys.asc` (ASCII-armored GPG public keys of the
release signers) exists and `git verify-tag` passes against a keyring containing only those keys. The tag must also be
annotated and its commit an ancestor of `origin/master`. The key file holds the owner's release-signing public key (`71C05F21AB93A5C529F38C54219BFC0B338968AB`).
The key file is the release trust root, so `.github/CODEOWNERS` requires owner review for it. The workflow also rejects a
signed tag object replayed under another name (embedded tag name must equal the ref) or one not peeling to the pushed SHA.

Pins verified online on 2026-11-29 (and again for the Dependabot/latest bumps: `actions/setup-go` v7.1.0 `d8cbb804...`,
`github/codeql-action` v4.39.6 `81959589...`, `actions/setup-node` v7.2.0 `8fccf151...`, `sigstore/cosign-installer` v4.1.4 `881c63bd...`, `zizmorcore/zizmor-action`
v0.9.2 `1b4550e9...`, each the peeled upstream tag; no new third-party or nested action): every `uses:` SHA in `.github/workflows` (including `actions/download-artifact`
v8.0.2 `9000827c...`) resolves to its commented tag in the upstream repository (`gh api repos/<owner>/<repo>/git/refs/tags/<tag>`,
annotated tags peeled), and the nested pins inside `trivy-action` v0.36.0 were read from its `action.yaml` at the pinned SHA.

The `build` job (read-only, runs `npm ci`) uploads the web bundles; `publish` (the only job with write tokens) downloads
them and never runs npm. `actions/download-artifact` is GitHub-owned, so it needs no allow-list entry.

## Logo

The logo stays SVG (`.github/assets/logo.svg`, referenced by `README.md`). No pinned SVG-to-PNG converter is vendored
(`go.mod` tool directives carry none), so no PNG variant is generated. Gap: social-preview PNG must be exported by hand.
