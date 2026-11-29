---
title: Release verification
weight: 7
---

Verify a release before running it (example: `v0.1.0-rc.1`; every command below was run against it). The signing identity is
the release workflow at the tag:

```sh
ID='^https://github.com/arush-sal/leasegate/.github/workflows/release.yml@refs/tags/v0.1.0-rc.1$'
ISS=https://token.actions.githubusercontent.com
gh release download v0.1.0-rc.1 -R arush-sal/leasegate
sha256sum --ignore-missing -c checksums.txt
cosign verify-blob --bundle checksums.txt.sigstore.json --certificate-identity-regexp "$ID" \
  --certificate-oidc-issuer "$ISS" checksums.txt          # same for any archive, SBOM or the chart .tgz
gh attestation verify leasegate_0.1.0-rc.1_linux_amd64.tar.gz -R arush-sal/leasegate \
  --signer-workflow arush-sal/leasegate/.github/workflows/release.yml

# Images (multi-arch linux/amd64 + linux/arm64) and the chart are signed by digest; images also carry provenance.
d=$(docker buildx imagetools inspect ghcr.io/arush-sal/leasegate:0.1.0-rc.1-embedded --format '{{json .Manifest.Digest}}' | tr -d '"')
cosign verify "ghcr.io/arush-sal/leasegate@$d" --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS"
gh attestation verify "oci://ghcr.io/arush-sal/leasegate@$d" -R arush-sal/leasegate
helm show chart oci://ghcr.io/arush-sal/charts/leasegate --version 0.1.0-rc.1
cosign verify ghcr.io/arush-sal/charts/leasegate@<chart digest> --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS"
```

Images: `ghcr.io/arush-sal/leasegate:<version>-embedded`, `:<version>-headless` and `ghcr.io/arush-sal/leasegate-web:<version>`
(public). SPDX SBOMs ship next to each archive and the chart. Build provenance is produced while the repository variable
`ATTESTATIONS_ENABLED` is `true`; cosign bundles are always published. Tags are `vX.Y.Z` or `vX.Y.Z-rc.N`, must be annotated
and GPG-signed by a key in `.github/release-signing-keys.asc`, and the tagged commit must be on `master`.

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
