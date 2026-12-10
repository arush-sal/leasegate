# THIRD_PARTY_NOTICES (DRAFT)

> **DRAFT. NOT FINAL. NOT LEGAL ADVICE.** Generated during Phase 0 (2026-11-15) from lockfiles with
> `scripts/license-inventory.sh`. It lists only components linked into the `leasegate` Go binary and
> bundled into the web build. It does not cover container base layers, Dex, PostgreSQL, the docs site or
> redistributed tools (see `docs/license-risk-matrix.md`). Before any release it must be regenerated from
> the final artifacts, completed with each upstream LICENSE/NOTICE text, and reviewed by a lawyer.
> No compliance pass is claimed.

LeaseGate is licensed under the Business Source License 1.1 (see `LICENSE`), which applies only to
LeaseGate's original source. Each component below stays under its own license; calling the bundle
BUSL-1.1 does not relicense third-party code. The full license text of each component must ship with each
release (Go modules: the `LICENSE`/`NOTICE` of the listed version; npm: the package `LICENSE`). The
minified web bundle strips license comments, so notices must be shipped separately.

## Go standard library and runtime (linked into every binary)

| Component | License | Copyright |
|---|---|---|
| Go standard library and runtime (go1.27.5) | BSD-3-Clause | Copyright 2009 The Go Authors |

## Go modules linked into the binary (38)

Found with `go list -deps` over `./cmd/... ./internal/... ./policies/...`; licenses via go-licenses v2.0.1.
"see upstream" = the LICENSE text has no copyright line; take it from the upstream repository and its
`NOTICE` (present for `coreos/go-oidc` and `go.yaml.in/yaml`, which must be preserved).

| Module | Version | License (SPDX) | Copyright |
|---|---|---|---|
| github.com/agnivade/levenshtein | v1.2.2 | MIT | Copyright (c) 2015 Agniva De Sarker |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT | Copyright (c) 2016 Caleb Spare |
| github.com/coreos/go-oidc/v3 | v3.21.0 | Apache-2.0 | see upstream LICENSE/NOTICE |
| github.com/gobwas/glob | v1.1.0 | MIT | Copyright (c) 2016 Sergey Kamardin |
| github.com/go-jose/go-jose/v4 | v4.1.9 | Apache-2.0 + BSD-3-Clause | see upstream LICENSE/NOTICE |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | Copyright (c) 2009,2014 Google Inc. All rights reserved. |
| github.com/jackc/pgpassfile | v1.0.0 | MIT | Copyright (c) 2019 Jack Christensen |
| github.com/jackc/pgservicefile | v0.0.0-20240606120523-5a60cdf6a761 | MIT | Copyright (c) 2020 Jack Christensen |
| github.com/jackc/pgx/v5 | v5.13.0 | MIT | Copyright (c) 2013-2021 Jack Christensen |
| github.com/jackc/puddle/v2 | v2.2.3 | MIT | Copyright (c) 2018 Jack Christensen |
| github.com/lestrrat-go/blackmagic | v1.0.4 | MIT | Copyright (c) 2021 lestrrat-go |
| github.com/lestrrat-go/dsig | v1.4.0 | MIT | Copyright (c) 2025 lestrrat-go |
| github.com/lestrrat-go/httpcc | v1.0.1 | MIT | Copyright (c) 2020 lestrrat-go |
| github.com/lestrrat-go/httprc/v3 | v3.0.6 | MIT | Copyright (c) 2022 lestrrat |
| github.com/lestrrat-go/jwx/v3 | v3.4.0 | MIT | Copyright (c) 2015 lestrrat |
| github.com/lestrrat-go/option/v2 | v2.0.0 | MIT | Copyright (c) 2021 lestrrat-go |
| github.com/open-policy-agent/opa | v1.22.4 | Apache-2.0 + BSD-3-Clause | see upstream LICENSE/NOTICE |
| github.com/riverqueue/river/riverdriver/riverpgxv5 | v0.51.2 | MPL-2.0 | see upstream LICENSE/NOTICE |
| github.com/riverqueue/river/riverdriver | v0.51.2 | MPL-2.0 | see upstream LICENSE/NOTICE |
| github.com/riverqueue/river/rivershared | v0.51.2 | MPL-2.0 | see upstream LICENSE/NOTICE |
| github.com/riverqueue/river/rivertype | v0.51.2 | MPL-2.0 | see upstream LICENSE/NOTICE |
| github.com/riverqueue/river | v0.51.2 | MPL-2.0 | see upstream LICENSE/NOTICE |
| github.com/sirupsen/logrus | v1.10.2 | MIT | Copyright (c) 2014 Simon Eskildsen |
| github.com/tidwall/gjson | v1.20.3 | MIT | Copyright (c) 2016 Josh Baker |
| github.com/tidwall/match | v1.2.0 | MIT | Copyright (c) 2016 Josh Baker |
| github.com/tidwall/pretty | v1.3.0 | MIT | Copyright (c) 2017 Josh Baker |
| github.com/tidwall/sjson | v1.2.9 | MIT | Copyright (c) 2016 Josh Baker |
| github.com/valyala/fastjson | v1.6.10 | MIT | Copyright (c) 2018 Aliaksandr Valialkin |
| github.com/vektah/gqlparser/v2 | v2.5.64 | MIT | Copyright (c) 2018 Adam Scarr |
| github.com/xeipuuv/gojsonpointer | v0.0.0-20190905194746-02993c407bfb | Apache-2.0 | see upstream LICENSE/NOTICE |
| github.com/xeipuuv/gojsonreference | v0.0.0-20180127040603-bd5ef7bd5415 | Apache-2.0 | see upstream LICENSE/NOTICE |
| github.com/yashtewari/glob-intersection | v0.2.0 | Apache-2.0 | see upstream LICENSE/NOTICE |
| golang.org/x/oauth2 | v0.38.0 | BSD-3-Clause | Copyright 2009 The Go Authors. |
| golang.org/x/sync | v0.25.0 | BSD-3-Clause | Copyright 2009 The Go Authors. |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause | Copyright 2009 The Go Authors. |
| golang.org/x/text | v0.44.0 | BSD-3-Clause | Copyright 2009 The Go Authors. |
| google.golang.org/protobuf | v1.36.12 | BSD-3-Clause | Copyright (c) 2018 The Go Authors. All rights reserved. |
| go.yaml.in/yaml/v3 | v3.0.6 | MIT AND Apache-2.0 | see upstream LICENSE/NOTICE |

### Phase 1 additions (Step F, 2026-11-15)

Linked into the `./cmd/... ./internal/... ./policies/... ./migrations/...` package set by Phase 1
foundation code (goose via `migrations`, Prometheus via `internal/observability`). They enter the release
binary once `leasegate migrate` / `worker` (W3, W4) import those packages. Licenses read from the module
cache LICENSE/NOTICE files. `golang.org/x/time` v0.16.0 (BSD-3-Clause, Copyright 2009 The Go Authors) is
required in `go.mod` for W1's rate limiter but not yet imported.

| Module | Version | License (SPDX) | Copyright |
|---|---|---|---|
| github.com/beorn7/perks | v1.0.1 | MIT | Copyright (C) 2013 Blake Mizerany |
| github.com/mfridman/interpolate | v0.2.0 | MIT | Copyright (c) 2014-2017 Buildkite Pty Ltd |
| github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause | Copyright (c) 2011, Open Knowledge Foundation Ltd. |
| github.com/pressly/goose/v3 | v3.30.1 | MIT | Original work Copyright (c) 2012 Liam Staskawicz (see upstream LICENSE) |
| github.com/prometheus/client_golang | v1.25.0 | Apache-2.0 (+ BSD-3-Clause `internal/github.com/golang/gddo`) | see upstream LICENSE/NOTICE |
| github.com/prometheus/client_model | v0.6.3 | Apache-2.0 | see upstream LICENSE/NOTICE |
| github.com/prometheus/common | v0.72.0 | Apache-2.0 | see upstream LICENSE/NOTICE |
| github.com/prometheus/procfs | v0.23.0 | Apache-2.0 | see upstream LICENSE/NOTICE |
| github.com/sethvargo/go-retry | v0.5.0 | Apache-2.0 | see upstream LICENSE |
| go.uber.org/multierr | v1.11.0 | MIT | Copyright (c) 2017-2021 Uber Technologies, Inc. |

The four `prometheus/*` modules ship a `NOTICE` file that must be preserved (Apache-2.0 s4(d)).

### Phase 2 additions (workstream A, 2026-11-15)

AWS SDK for Go v2, linked by the AWS IAM adapter (`internal/providers/awsiam`) and the worker. Licenses read
from the module cache. `aws-sdk-go-v2` and `smithy-go` ship a `NOTICE` file that must be preserved
(Apache-2.0 s4(d)); both vendor a BSD-3-Clause `internal/sync/singleflight` (Copyright 2013 The Go Authors).

| Module | Version | License (SPDX) | Copyright |
|---|---|---|---|
| github.com/aws/aws-sdk-go-v2 | v1.48.0 | Apache-2.0 (+ BSD-3-Clause vendored `internal/sync/singleflight`) | Copyright 2015 Amazon.com, Inc. or its affiliates. All Rights Reserved. (NOTICE: also Copyright 2014-2015 Stripe, Inc.) |
| github.com/aws/aws-sdk-go-v2/config | v1.33.18 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/credentials | v1.21.0 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/feature/ec2/imds | v1.20.9 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/internal/configsources | v1.5.12 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 | v2.8.12 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/internal/v4a | v1.5.12 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/service/eks | v1.105.6 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/service/iam | v1.66.0 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding | v1.13.25 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/service/internal/presigned-url | v1.14.12 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/service/signin | v1.13.1 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/service/sso | v1.39.5 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/service/ssooidc | v1.44.5 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/aws-sdk-go-v2/service/sts | v1.52.0 | Apache-2.0 | Copyright Amazon.com, Inc. or its affiliates (see upstream LICENSE) |
| github.com/aws/smithy-go | v1.28.9 | Apache-2.0 (+ BSD-3-Clause vendored `internal/sync/singleflight`, `stdlib` json) | Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved. (NOTICE) |

### Phase 4 additions (workstream A, 2026-11-16)

go-github, linked by the GitHub adapter (`internal/providers/github`) and the worker. Licenses read from
the module cache; neither ships a `NOTICE` file.

| Module | Version | License (SPDX) | Copyright |
|---|---|---|---|
| github.com/google/go-github/v93 | v93.0.0 | BSD-3-Clause | Copyright (c) 2013 The go-github AUTHORS. All rights reserved. |
| github.com/google/go-querystring | v1.2.0 | BSD-3-Clause | Copyright (c) 2013 Google. All rights reserved. |

MPL-2.0 (River, 5 modules): Source Code Form is at https://github.com/riverqueue/river, tag `v0.51.2`
(sub-modules `riverdriver/v0.51.2`, `riverdriver/riverpgxv5/v0.51.2`, `rivershared/v0.51.2`,
`rivertype/v0.51.2`). LeaseGate does not modify these files. Any future modification of a River file must
be published under MPL-2.0.

## npm packages in the web build's runtime dependency closure (cp2, 2026-11-16)

From `apps/web/package-lock.json` (`npm ls --omit=dev --all`, type-only `@types/*`/`csstype` excluded). Any of these
may be bundled into `dist` as UI screens adopt the shared components (Vite tree-shakes unused ones); the list is the
superset so notices stay complete. The two `@fontsource-variable/*` packages ship font files (`.woff2`) in `dist`
under the SIL Open Font License 1.1: the fonts are bundled unmodified and are not sold by themselves; keep the OFL
text with the notices.

| Package | Version | License (SPDX) | Copyright |
|---|---|---|---|
| aria-hidden | 1.2.6 | MIT | Copyright (c) 2017 Anton Korzunov |
| class-variance-authority | 0.7.1 | Apache-2.0 | Copyright 2022 Joe Bell |
| clsx | 2.1.1 | MIT | Copyright (c) Luke Edwards |
| cookie-es | 3.1.1 | MIT | Cookie-es copyright (c) Pooya Parsa <pooya@pi0.io> |
| detect-node-es | 1.1.0 | MIT | Copyright (c) 2017 Ilya Kantor |
| @floating-ui/core | 1.8.0 | MIT | Copyright (c) 2021-present Floating UI contributors |
| @floating-ui/dom | 1.8.0 | MIT | Copyright (c) 2021-present Floating UI contributors |
| @floating-ui/react-dom | 2.1.9 | MIT | Copyright (c) 2021-present Floating UI contributors |
| @floating-ui/utils | 0.2.12 | MIT | Copyright (c) 2021-present Floating UI contributors |
| @fontsource-variable/inter | 5.3.0 | OFL-1.1 | Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter) |
| @fontsource-variable/jetbrains-mono | 5.3.0 | OFL-1.1 | Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono) |
| get-nonce | 1.0.1 | MIT | Copyright (c) 2020 Anton Korzunov |
| lucide-react | 1.73.0 | ISC | Copyright (c) 2026 Lucide Icons and Contributors |
| @radix-ui/primitive | 1.2.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-arrow | 1.1.17 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-collection | 1.2.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-compose-refs | 1.1.5 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-context | 1.3.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-direction | 1.2.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-dismissable-layer | 1.2.1 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-dropdown-menu | 2.2.1 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-focus-guards | 1.2.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-focus-scope | 1.3.1 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-id | 1.1.4 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-menu | 2.2.1 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-popper | 1.4.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-portal | 1.2.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-presence | 1.1.11 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-primitive | 2.2.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-roving-focus | 1.2.1 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-slot | 1.5.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-tabs | 1.2.1 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-tooltip | 1.4.1 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-use-callback-ref | 1.1.5 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-use-controllable-state | 1.3.0 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-use-effect-event | 0.0.5 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-use-is-hydrated | 0.1.3 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-use-layout-effect | 1.1.4 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-use-rect | 1.1.4 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-use-size | 1.1.5 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/react-visually-hidden | 1.2.13 | MIT | Copyright (c) 2022 WorkOS |
| @radix-ui/rect | 1.1.3 | MIT | Copyright (c) 2022 WorkOS |
| react | 19.3.1 | MIT | Copyright (c) Meta Platforms, Inc. and affiliates. |
| react-dom | 19.3.1 | MIT | Copyright (c) Meta Platforms, Inc. and affiliates. |
| react-remove-scroll | 2.7.2 | MIT | Copyright (c) 2017 Anton Korzunov |
| react-remove-scroll-bar | 2.3.8 | MIT | Copyright (c) 2017 Anton Korzunov |
| react-router | 8.5.1 | MIT | Copyright (c) React Training LLC 2015-2019 |
| react-style-singleton | 2.2.3 | MIT | Copyright (c) 2017 Anton Korzunov |
| @remix-run/route-pattern | 0.22.1 | MIT | Copyright (c) 2025 Shopify Inc. |
| scheduler | 0.28.0 | MIT | Copyright (c) Meta Platforms, Inc. and affiliates. |
| tailwind-merge | 3.7.0 | MIT | Copyright (c) 2021 Dany Castillo |
| tslib | 2.9.1 | 0BSD | Copyright (c) Microsoft Corporation. |
| use-callback-ref | 1.3.3 | MIT | Copyright (c) 2017 Anton Korzunov |
| use-sidecar | 1.1.3 | MIT | Copyright (c) 2017 Anton Korzunov |
