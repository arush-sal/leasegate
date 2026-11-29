---
title: Install
weight: 9
---

Latest pre-release: [`v0.1.0-rc.1`](https://github.com/arush-sal/leasegate/releases/tag/v0.1.0-rc.1); or build from source
(`make build`). Artifacts per release: archives for
`leasegate` (embedded UI) and `leasegate-headless`, the `leasegate-web` static bundle, `checksums.txt`, SPDX SBOMs, images at
`ghcr.io/arush-sal/leasegate` and `ghcr.io/arush-sal/leasegate-web`, and the Helm chart at
`oci://ghcr.io/arush-sal/charts`. See [Release verification](../release-verification).

The binary does not include Dex or PostgreSQL; deploy them separately.
