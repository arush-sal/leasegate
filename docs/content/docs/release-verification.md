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

Images and the Helm chart are signed by digest (`cosign verify ghcr.io/arush-sal/leasegate@sha256:...`). SPDX SBOMs ship next
to each archive. Tags are `vX.Y.Z` or `vX.Y.Z-rc.N`, must be annotated, and the tagged commit must be on `master`.
