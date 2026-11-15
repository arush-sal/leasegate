---
title: Install
weight: 9
---

No release is published yet; build from source (`make build`). Planned artifacts per release: archives for
`leasegate` (embedded UI) and `leasegate-headless`, the `leasegate-web` static bundle, `checksums.txt`, SPDX SBOMs, images at
`ghcr.io/arush-sal/leasegate` and `ghcr.io/arush-sal/leasegate-web`, and the Helm chart at
`oci://ghcr.io/arush-sal/charts`. See [Release verification](../release-verification).

The binary does not include Dex or PostgreSQL; deploy them separately.
