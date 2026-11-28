---
title: Release verification
weight: 7
---

No release has been published yet. When one exists, verify before running it:

```sh
sha256sum -c checksums.txt
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/arush-sal/leasegate/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
gh attestation verify <artifact> --repo arush-sal/leasegate
```

Build provenance (`gh attestation verify`) is published only while the repository variable `ATTESTATIONS_ENABLED` is
`true` (attestations on a private repository need GitHub Enterprise Cloud); the cosign bundles are always published.
The Helm chart is pushed to `oci://ghcr.io/arush-sal/charts/leasegate` and signed by digest.

Images and the Helm chart are signed by digest (`cosign verify ghcr.io/arush-sal/leasegate@sha256:...`). SPDX SBOMs ship next
to each archive. Tags are `vX.Y.Z` or `vX.Y.Z-rc.N`, must be annotated, and the tagged commit must be on `master`.

## Local release proof

`make release-proof` rehearses a release on one machine without publishing anything:

1. `make snapshot`: GoReleaser (pinned in `tools/goreleaser/go.mod`) builds both binaries (embedded UI and headless)
   for linux/darwin/windows, the web bundle, `checksums.txt`, SPDX SBOMs per archive (syft) and the images, loaded
   into the local Docker daemon. Signing and publishing are skipped.
2. `make build-chart`: lints and packages the Helm chart into `dist/chart/`.
3. `make sbom`: SPDX SBOM for the chart package.
4. `make release-manifest`: `dist/release-manifest.json`; every artifact must map to HEAD and the policy digest
   (needs a clean, committed worktree).
5. `scripts/cosign-proof.sh`: generates an ephemeral cosign key pair in a temp dir (empty password), signs and verifies
   `dist/checksums.txt` (a tampered copy must fail), then pushes one snapshot image to a throwaway registry container
   on `127.0.0.1` and signs and verifies it by digest. No transparency log is used; the private key is deleted on exit
   and is never committed. Real releases sign keyless in CI.
