# License and redistribution risk matrix (Phase 0, workstream H)

> **I am not a lawyer and this is not legal advice.** This matrix is engineering evidence for a human
> legal/licence owner. It **does not declare a compliance pass**. Final licensing, attribution and
> redistribution must be reviewed by counsel before any public release (spec 12.3). No final container
> images, SBOM or docs site exist yet, so image and docs rows are provisional.

Date: 2026-11-15. Branch `p0-license`. Reproduce with `scripts/license-inventory.sh`.
Companion files: `THIRD_PARTY_NOTICES.md` (DRAFT), `docs/adr/0007-license-bsl.md`.

## 1. Summary

| Item | Result |
|---|---|
| Go modules linked into the `leasegate` binary (third-party, excl. LeaseGate) | **38** (MIT 20, Apache-2.0 6 (two also carry BSD-3-Clause files), BSD-3-Clause 6, MPL-2.0 5, MIT AND Apache-2.0 1 (`go.yaml.in/yaml/v3`)) plus Go stdlib (BSD-3-Clause) |
| Go packages reported by go-licenses (incl. vendored/internal sub-licenses) | 43 (8 Apache-2.0, 9 BSD-3-Clause, 21 MIT, 5 MPL-2.0) |
| npm packages bundled into the web `dist` | **8** at Phase 0 (7 MIT, 1 Apache-2.0); **cp2 (2026-11-16): runtime closure is 55** (50 MIT, 1 Apache-2.0, 1 ISC `lucide-react`, 1 0BSD `tslib`, 2 OFL-1.1 fonts), see 3.2 cp2 additions |
| npm packages in lockfile (dev included, not redistributed) | 313: MIT 245, Apache-2.0 23, MPL-2.0 13 (incl. dev-only `axe-core` 4.14.0, test-time a11y checks, not bundled), ISC 12, BSD-2 8, BlueOak 4, BSD-3 3, 0BSD 2, Python-2.0 1, CC-BY-4.0 1, MIT OR CC0-1.0 1 |
| Copyleft in linked Go deps | **MPL-2.0: `github.com/riverqueue/river` and 4 sub-modules** (file-level, weak copyleft) |
| Copyleft or unknown in bundled npm | **none** |
| Unknown / NOASSERTION in linked or bundled | **none** (all 42 npm "unknown" rows were uninstalled optional platform packages; lockfile `license` field gives MIT/MPL-2.0/0BSD) |
| Strong copyleft (GPL/AGPL/LGPL) in linked or bundled | **none** |
| GPL in a candidate **container base** | **yes: Alpine `busybox` (GPL-2.0-only) and several other GPL/LGPL apk packages in `nginx-unprivileged:alpine`** (see 3.3) |

Blockers, in short:

- **For BSL now:** none found in linked or bundled code. Open items are owner decisions (section 5) and the web-image base choice (busybox GPL-2.0).
- **For GPLv3 at the Change Date:** none found in linked or bundled code (no GPL-2.0-only, no incompatible licence; Apache-2.0 and MPL-2.0 are one-way compatible with GPLv3). The only GPL-2.0-only material is in an Alpine image base, which is aggregation not linking, but must not be treated as covered by LeaseGate's change licence.

## 2. Evidence (commands and exit codes)

All run in `.worktrees/p0-license`, 2026-11-15. Outputs kept in the session scratchpad, not committed.

| # | Command | Exit |
|---|---|---|
| 1 | `go list -deps -f '{{if not .Standard}}{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/... ./internal/... ./policies/... \| sort -u` (39 lines, 1 is LeaseGate itself) | 0 |
| 2 | `go run github.com/google/go-licenses/v2@latest report ./cmd/... ./internal/... ./policies/... --template=...` (resolved v2.0.1; only errors were "no license found" for LeaseGate's own packages) | 0 |
| 3 | `cd apps/web && source ~/.nvm/nvm.sh && nvm use && npm ci --no-audit --no-fund` (node v26.13.1) | 0 |
| 4 | `npm run build:standalone` (tsc + vite 8.3.8, 23 modules, `dist-standalone/assets/index-*.js` 253 kB) | 0 |
| 5 | `npx vite build --mode standalone --sourcemap --outDir <scratch>` then list `node_modules/<pkg>` entries in the sourcemap `sources` (bundled set = 8) | 0 |
| 6 | `scripts/license-inventory.sh <scratch>` (first run exit 2 on a path bug I fixed; re-run) | 0 |
| 7 | `docker pull gcr.io/distroless/static-debian13:nonroot`, `nginxinc/nginx-unprivileged:alpine`, `caddy:alpine`; `docker export` and `apk info -a` / `tar` read of `usr/share/doc/*/copyright` | 0 |
| 8 | `gh api repos/<owner>/<repo> --jq .license.spdx_id` for tools, Hextra, Hugo, Dex, charts, Caddy | 0 |
| 9 | `grep` of `Incompatible With Secondary Licenses` in `riverqueue/river@v0.51.2` (appears only as the LICENSE's Exhibit B template text; no `.go` file carries the notice) | 0 |

Facts verified: OPA v1.22.4 = Apache-2.0 (plus BSD-3 / Apache vendored internals); River v0.51.2 = MPL-2.0 (confirmed, all 5 river modules); pgx v5.13.0 = MIT; go-oidc v3.21.0 = Apache-2.0 (has `NOTICE`); golang.org/x/oauth2 v0.38.0 = BSD-3-Clause; go-jose/v4 v4.1.9 = Apache-2.0 with BSD-3-Clause in `json/`.
Note: go.mod also lists `segmentio/asm`, `goccy/go-json`, `decred/dcrd/dcrec/secp256k1/v4`, `lestrrat-go/dsig-secp256k1` but they are **not** in the linked set (not imported by the packages in scope); re-check if build tags change.

## 3. Matrix

Columns: **BSL now** = may the component be distributed alongside LeaseGate's BUSL-1.1 code? **GPLv3 at CD** = compatible when LeaseGate's original code converts to GPLv3 on the Change Date (2030-11-15)? Third-party components always keep their own licences; the conversion only affects LeaseGate's original code.

### 3.1 Go modules linked into the binary

Rule of thumb applied: MIT/BSD-3/Apache-2.0 are compatible with BUSL distribution (permissive, notice only) and with GPLv3 (Apache-2.0 is one-way compatible with GPLv3, not GPLv2-only). MPL-2.0 is file-level copyleft allowing a "Larger Work" under other terms (MPL s3.3) and is GPL-compatible through its secondary-license clause unless the source carries the Exhibit B "Incompatible With Secondary Licenses" notice (not present in River v0.51.2 files; verify again on upgrade).

| Component | Version | License (SPDX) | Distributed as | Obligations | BSL now | GPLv3 at CD | Risk | Action |
|---|---|---|---|---|---|---|---|---|
| Go standard library + runtime | go1.27.5 | BSD-3-Clause | linked | Notice + text | Yes | OK | Low | List in notices (done in draft) |
| `github.com/agnivade/levenshtein` | v1.2.2 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/cespare/xxhash/v2` | v2.3.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/coreos/go-oidc/v3` | v3.21.0 | Apache-2.0 | linked | Notice + license text (+ NOTICE file if upstream has one) | Yes | OK | Low | None |
| `github.com/gobwas/glob` | v1.1.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/go-jose/go-jose/v4` | v4.1.9 | Apache-2.0 + BSD-3-Clause | linked | Notice + license text (+ NOTICE file if upstream has one) | Yes | OK | Low | None |
| `github.com/google/uuid` | v1.6.0 | BSD-3-Clause | linked | Notice + license text (binary redistribution reproduces copyright) | Yes | OK | Low | None |
| `github.com/jackc/pgpassfile` | v1.0.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/jackc/pgservicefile` | v0.0.0-20240606120523-5a60cdf6a761 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/jackc/pgx/v5` | v5.13.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/jackc/puddle/v2` | v2.2.3 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/lestrrat-go/blackmagic` | v1.0.4 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/lestrrat-go/dsig` | v1.4.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/lestrrat-go/httpcc` | v1.0.1 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/lestrrat-go/httprc/v3` | v3.0.6 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/lestrrat-go/jwx/v3` | v3.4.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/lestrrat-go/option/v2` | v2.0.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/open-policy-agent/opa` | v1.22.4 | Apache-2.0 + BSD-3-Clause | linked | Notice + license text (+ NOTICE file if upstream has one) | Yes | OK | Low | None |
| `github.com/riverqueue/river/riverdriver/riverpgxv5` | v0.51.2 | MPL-2.0 | linked | MPL-2.0 file-level: keep notice, provide River source link (unmodified), never modify River files without publishing them | Yes | OK (MPL 2.0 s3.3 secondary license; no Exhibit B notice in source files) | Low | Keep; see 4.2 |
| `github.com/riverqueue/river/riverdriver` | v0.51.2 | MPL-2.0 | linked | MPL-2.0 file-level: keep notice, provide River source link (unmodified), never modify River files without publishing them | Yes | OK (MPL 2.0 s3.3 secondary license; no Exhibit B notice in source files) | Low | Keep; see 4.2 |
| `github.com/riverqueue/river/rivershared` | v0.51.2 | MPL-2.0 | linked | MPL-2.0 file-level: keep notice, provide River source link (unmodified), never modify River files without publishing them | Yes | OK (MPL 2.0 s3.3 secondary license; no Exhibit B notice in source files) | Low | Keep; see 4.2 |
| `github.com/riverqueue/river/rivertype` | v0.51.2 | MPL-2.0 | linked | MPL-2.0 file-level: keep notice, provide River source link (unmodified), never modify River files without publishing them | Yes | OK (MPL 2.0 s3.3 secondary license; no Exhibit B notice in source files) | Low | Keep; see 4.2 |
| `github.com/riverqueue/river` | v0.51.2 | MPL-2.0 | linked | MPL-2.0 file-level: keep notice, provide River source link (unmodified), never modify River files without publishing them | Yes | OK (MPL 2.0 s3.3 secondary license; no Exhibit B notice in source files) | Low | Keep; see 4.2 |
| `github.com/sirupsen/logrus` | v1.10.2 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/tidwall/gjson` | v1.20.3 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/tidwall/match` | v1.2.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/tidwall/pretty` | v1.3.0 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/tidwall/sjson` | v1.2.9 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/valyala/fastjson` | v1.6.10 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/vektah/gqlparser/v2` | v2.5.64 | MIT | linked | Notice + license text | Yes | OK | Low | None |
| `github.com/xeipuuv/gojsonpointer` | v0.0.0-20190905194746-02993c407bfb | Apache-2.0 | linked | Notice + license text (+ NOTICE file if upstream has one) | Yes | OK | Low | None |
| `github.com/xeipuuv/gojsonreference` | v0.0.0-20180127040603-bd5ef7bd5415 | Apache-2.0 | linked | Notice + license text (+ NOTICE file if upstream has one) | Yes | OK | Low | None |
| `github.com/yashtewari/glob-intersection` | v0.2.0 | Apache-2.0 | linked | Notice + license text (+ NOTICE file if upstream has one) | Yes | OK | Low | None |
| `golang.org/x/oauth2` | v0.38.0 | BSD-3-Clause | linked | Notice + license text (binary redistribution reproduces copyright) | Yes | OK | Low | None |
| `golang.org/x/sync` | v0.25.0 | BSD-3-Clause | linked | Notice + license text (binary redistribution reproduces copyright) | Yes | OK | Low | None |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | linked | Notice + license text (binary redistribution reproduces copyright) | Yes | OK | Low | None |
| `golang.org/x/text` | v0.44.0 | BSD-3-Clause | linked | Notice + license text (binary redistribution reproduces copyright) | Yes | OK | Low | None |
| `google.golang.org/protobuf` | v1.36.12 | BSD-3-Clause | linked | Notice + license text (binary redistribution reproduces copyright) | Yes | OK | Low | None |
| `go.yaml.in/yaml/v3` | v3.0.6 | MIT AND Apache-2.0 (upstream LICENSE: libyaml-ported files MIT, all other files Apache-2.0) | linked | MIT and Apache-2.0 license texts plus the upstream `NOTICE` (Apache-2.0 s4) | Yes | OK | Low | None |

Phase 1 Step F additions (2026-11-15; licenses read from the module cache LICENSE/NOTICE files, no network):
linked into the `./cmd/... ./internal/... ./policies/... ./migrations/...` set, and into the release binary once
`leasegate migrate`/`worker` import `migrations` and `internal/observability` (W3/W4).

| Component | Version | License (SPDX) | Distributed as | Obligations | BSL now | GPLv3 at CD | Risk | Action |
|---|---|---|---|---|---|---|---|---|
| `github.com/pressly/goose/v3` | v3.30.1 | MIT | linked (migrations) | Notice + license text | Yes | OK | Low | None |
| `github.com/mfridman/interpolate` | v0.2.0 | MIT | linked (goose) | Notice + license text | Yes | OK | Low | None |
| `github.com/sethvargo/go-retry` | v0.5.0 | Apache-2.0 | linked (goose) | Notice + license text | Yes | OK | Low | None |
| `go.uber.org/multierr` | v1.11.0 | MIT | linked (goose) | Notice + license text | Yes | OK | Low | None |
| `github.com/prometheus/client_golang` | v1.25.0 | Apache-2.0 (+ BSD-3-Clause vendored `gddo`) | linked (observability) | Notice + license text + **NOTICE file** | Yes | OK | Low | Preserve NOTICE |
| `github.com/prometheus/client_model` | v0.6.3 | Apache-2.0 | linked | Notice + license text + NOTICE | Yes | OK | Low | Preserve NOTICE |
| `github.com/prometheus/common` | v0.72.0 | Apache-2.0 | linked | Notice + license text + NOTICE | Yes | OK | Low | Preserve NOTICE |
| `github.com/prometheus/procfs` | v0.23.0 | Apache-2.0 | linked | Notice + license text + NOTICE | Yes | OK | Low | Preserve NOTICE |
| `github.com/beorn7/perks` | v1.0.1 | MIT | linked (prometheus) | Notice + license text | Yes | OK | Low | None |
| `github.com/munnerz/goautoneg` | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause | linked (promhttp) | Notice + license text | Yes | OK | Low | None |
| `golang.org/x/time` | v0.16.0 | BSD-3-Clause | required in go.mod, not yet imported (W1 rate limiter) | Notice when linked | Yes | OK | Low | Re-run inventory when imported |

Phase 2 workstream A additions (2026-11-15; licenses read from the module cache LICENSE/NOTICE files):
the AWS SDK for Go v2 (`service/iam`, `config` and their dependencies), linked through `internal/providers/awsiam`
and `cmd/leasegate` (worker). `service/sts` is linked only as a dependency of the default credential chain.

| Component | Version | License (SPDX) | Distributed as | Obligations | BSL now | GPLv3 at CD | Risk | Action |
|---|---|---|---|---|---|---|---|---|
| `github.com/aws/aws-sdk-go-v2` | v1.48.0 | Apache-2.0 (+ BSD-3-Clause vendored `internal/sync/singleflight`) | linked (AWS IAM adapter, worker) | Notice + license text + **NOTICE file** | Yes | OK | Low | Preserve NOTICE |
| `github.com/aws/aws-sdk-go-v2/config` | v1.33.18 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/credentials` | v1.21.0 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/feature/ec2/imds` | v1.20.9 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/internal/configsources` | v1.5.12 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/internal/endpoints/v2` | v2.8.12 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/internal/v4a` | v1.5.12 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/service/eks` | v1.105.6 | Apache-2.0 | linked (EKS access entry adapter, worker; Phase 3) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/service/iam` | v1.66.0 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding` | v1.13.25 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/service/internal/presigned-url` | v1.14.12 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/service/signin` | v1.13.1 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/service/sso` | v1.39.5 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/service/ssooidc` | v1.44.5 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/aws-sdk-go-v2/service/sts` | v1.52.0 | Apache-2.0 | linked (AWS IAM adapter, worker) | Notice + license text | Yes | OK | Low | None |
| `github.com/aws/smithy-go` | v1.28.9 | Apache-2.0 (+ BSD-3-Clause vendored `internal/sync/singleflight`, `stdlib` json) | linked (AWS IAM adapter, worker) | Notice + license text + **NOTICE file** | Yes | OK | Low | Preserve NOTICE |
| `github.com/google/go-github/v93` | v93.0.0 | BSD-3-Clause | linked (GitHub adapter, worker; Phase 4) | Notice + license text | Yes | OK | Low | None |
| `github.com/google/go-querystring` | v1.2.0 | BSD-3-Clause | linked (go-github dependency, worker; Phase 4) | Notice + license text | Yes | OK | Low | None |

`golang.org/x/oauth2/google` (W2 directory client) is a package of the already-listed `golang.org/x/oauth2`
module; importing it will add `cloud.google.com/go/compute/metadata` (Apache-2.0) to the linked set: re-run
the inventory then. No copyleft or unknown licence was added in Phase 1 Step F.

Notes on specific modules:

- `github.com/open-policy-agent/opa` v1.22.4: Apache-2.0; vendored internals carry BSD-3-Clause (`edittree/bitvector`, `methodlesstemplate`) and Apache-2.0 (`gojsonschema`, `semver`). Embedded, unmodified.
- `github.com/riverqueue/river*` v0.51.2: **MPL-2.0 (copyleft, file level)**. OSS only, no River Pro. LeaseGate imports it unmodified, so obligations are: keep the MPL notice, make the River source available (point to the upstream tag; one-line source offer in notices), and publish any modified River file under MPL-2.0. LeaseGate's own files are a separate "Larger Work" and keep BUSL-1.1. See ADR-0004.
- `github.com/go-jose/go-jose/v4` and `lestrrat-go/jwx/v3`: both appear because `go-oidc` and OPA use them; both permissive.
- `github.com/coreos/go-oidc/v3` and `go.yaml.in/yaml/v3` ship a `NOTICE` file: Apache-2.0 s4(d) and the yaml notice require preserving it in notices.

### 3.2 npm and web assets

| Component | Version | License (SPDX) | Distributed as | Obligations | BSL now | GPLv3 at CD | Risk | Action |
|---|---|---|---|---|---|---|---|---|
| react | 19.3.1 | MIT | bundled in `dist` | Notice (bundle strips license comments) | Yes | OK | Low | Ship notices with web bundle and `leasegate-web` image |
| react-dom | 19.3.1 | MIT | bundled | Notice | Yes | OK | Low | same |
| scheduler | 0.28.0 | MIT | bundled | Notice | Yes | OK | Low | same |
| @radix-ui/react-slot | 1.5.0 | MIT | bundled | Notice | Yes | OK | Low | same |
| @radix-ui/react-compose-refs | 1.1.5 | MIT | bundled | Notice | Yes | OK | Low | same |
| class-variance-authority | 0.7.1 | Apache-2.0 | bundled | Notice + license text | Yes | OK (Apache one-way) | Low | same |
| clsx | 2.1.1 | MIT | bundled | Notice | Yes | OK | Low | same |
| tailwind-merge | 3.7.0 | MIT | bundled | Notice | Yes | OK | Low | same |
| shadcn/ui component source | n/a (copied into `apps/web/src`) | MIT | copied source | Keep shadcn MIT notice if any component source is copied verbatim | Yes | OK | Low | Add shadcn/ui notice to final THIRD_PARTY_NOTICES if applicable |
| Tailwind CSS v4 (build input) | 4.3.5 | MIT | generated CSS only | The emitted CSS carries Tailwind's MIT header only if not stripped; not required for utility output | Yes | OK | Low | Optional notice |
| Fonts / icons / images | none found in `apps/web` | n/a | n/a | n/a | n/a | n/a | Low | Re-check when logo/fonts/icons are added |

#### cp2 additions (UI redesign foundation, 2026-11-16)

Runtime closure from `npm ls --omit=dev --all` in `apps/web` (55 packages, all listed with copyright in `THIRD_PARTY_NOTICES.md`). Vite tree-shakes unused components, so the shipped subset is smaller; the matrix covers the superset.

| Component | Version | License (SPDX) | Distributed as | Obligations | BSL now | GPLv3 at CD | Risk | Action |
|---|---|---|---|---|---|---|---|---|
| react-router (+ `@remix-run/route-pattern` 0.22.1, `cookie-es` 3.1.1) | 8.5.1 | MIT | bundled | Notice | Yes | OK | Low | Listed in notices |
| lucide-react (icons, SVG paths in JS) | 1.73.0 | ISC | bundled | Notice + license text (ISC is MIT-equivalent) | Yes | OK | Low | Listed in notices |
| @radix-ui/react-tooltip, react-tabs, react-dropdown-menu and their `@radix-ui/*` dependencies (29 packages) | see notices | MIT | bundled when used | Notice | Yes | OK | Low | Listed in notices |
| @floating-ui/core, dom, react-dom, utils | 1.8.0 / 1.8.0 / 2.1.9 / 0.2.12 | MIT | bundled (via Radix popper) | Notice | Yes | OK | Low | Listed in notices |
| react-remove-scroll, react-remove-scroll-bar, react-style-singleton, use-callback-ref, use-sidecar, aria-hidden, get-nonce, detect-node-es | see notices | MIT | bundled (via Radix menu) | Notice | Yes | OK | Low | Listed in notices |
| tslib | 2.9.1 | 0BSD | bundled (helper runtime) | none (0BSD) | Yes | OK | Low | Listed for completeness |
| **@fontsource-variable/inter** (Inter variable font) | 5.3.0 | **OFL-1.1** | `.woff2` files in `dist` | Keep copyright + OFL text with the fonts; fonts may not be sold by themselves; Reserved Font Name rules only apply to modified fonts (we ship unmodified) | Yes (font is a separate work, bundling allowed by OFL s2) | OK (OFL fonts may be bundled with GPL software; the font stays OFL) | Low | Ship OFL text in notices; never modify or rename the font files |
| **@fontsource-variable/jetbrains-mono** (JetBrains Mono variable font) | 5.3.0 | **OFL-1.1** | `.woff2` files in `dist` | same as Inter | Yes | OK | Low | same |

### 3.3 Dev-only tooling (not redistributed)

Not part of any release artifact, so their licences impose no redistribution duty. A tool's licence would matter only if we ship the tool, a vendored copy, or its output that embeds its code.

| Component | Version | License | Distributed as | Matters only if redistributed? | Risk | Action |
|---|---|---|---|---|---|---|
| TypeScript | 6.0.3 (npm dev) | Apache-2.0 | dev only | Apache notice | Low | none |
| @playwright/test, playwright, playwright-core (+ Chromium downloaded at test time) | 1.65.1 | Apache-2.0 (Chromium: BSD-3 and others) | dev/CI only (`make test-e2e`) | Apache notice; browser binaries never shipped | Low | Keep out of images |
| Vite / vitest / @vitejs/plugin-react | 8.3.8 / 5.1.0 / 6.3.0 | MIT | dev only | MIT notice | Low | none |
| ESLint, typescript-eslint, testing-library, jsdom | see lockfile | MIT / BSD | dev only | notice | Low | none |
| lightningcss (+ 11 platform binaries) | 1.33.0 | **MPL-2.0** | dev only (Tailwind/Vite CSS pipeline) | MPL only if the binary is shipped; output CSS is not covered | Low | Do not ship `node_modules`; keep out of images |
| caniuse-lite | 1.0.30001826 | CC-BY-4.0 | dev only (data) | Attribution if the data is redistributed | Low | none |
| BlueOak-1.0.0 packages (`minimatch`, `lru-cache`, `graceful-fs`, `@isaacs/...`) | see lockfile | BlueOak-1.0.0 | dev only | permissive, notice | Low | none |
| OPA CLI | 1.22.4 | Apache-2.0 | dev/CI via `go tool` | Apache notice if shipped | Low | none |
| Regal | 0.43.0 | Apache-2.0 | dev/CI | same | Low | none |
| sqlc | 1.31.1 | MIT | dev/CI; generated code is ours | none for generated code | Low | none |
| goose CLI | 3.30.1 | MIT (GitHub reports NOASSERTION because of a multi-copyright header; LICENSE text is MIT) | dev/CI; the goose **library** is linked since Phase 1 (section 3.1 additions) | notice (listed in 3.1) | Low | none |
| actionlint | 1.7.12 | MIT | dev/CI via `go tool` (added Phase 1) | MIT notice if shipped | Low | none |
| syft | 1.57.1 | Apache-2.0 | CI (SBOM generation) | Apache notice if shipped | Low | none |
| osv-scanner | 2.7.1 | Apache-2.0 | CI | same | Low | none |
| govulncheck (`x/vuln`) | 1.9.0 | BSD-3-Clause | CI | notice | Low | none |
| GoReleaser (OSS) | 2.20.2 | MIT | CI | none unless shipped; **Pro features are a separate commercial licence, do not use** | Low | none |
| golangci-lint | 2.15.0 | **GPL-3.0** | CI only | GPLv3 obligations arise only if the tool is distributed. Running it in CI does not make LeaseGate a derivative | Low | Never vendor or ship the binary; keep it a `go tool` dependency |
| Hugo extended | 0.170.1 (latest) | Apache-2.0 | CI docs build | Apache notice if shipped | Low | none |
| Cosign, Trivy, zizmor | per workflow | various (not verified here) | CI | not reviewed here | Low | Review when workflows exist |

Note `tools/go.mod` is a separate module, so these tools do not enter the binary's dependency graph (checked: they are absent from the section 3.1 set).

### 3.4 Separately deployed services and charts

Not linked into LeaseGate; communication is by OIDC and SQL over the network. "Combined distribution" matters only when we ship their images or charts ourselves.

| Component | Version | License | Distributed as | Obligations | BSL now | GPLv3 at CD | Risk | Action |
|---|---|---|---|---|---|---|---|---|
| Dex | v2.46.1 (chart appVersion 2.46.0) | Apache-2.0 | separate service; upstream image `ghcr.io/dexidp/dex` | Apache notice if we redistribute the image; referencing upstream avoids it. Official image has alpine (busybox GPL-2.0) and distroless variants; pick distroless | Yes | Yes (runtime protocol, not linked) | Low | Pin image by digest; prefer distroless variant; do not republish under our namespace without notices |
| dexidp Helm chart | dex-0.26.0 | Apache-2.0 | optional chart dependency | Apache notice, preserve chart LICENSE | Yes | Yes | Low | If vendored as a subchart, include its LICENSE |
| PostgreSQL | 18.7 (ADR-0004) | PostgreSQL License (BSD-like; `NOASSERTION` on GitHub is only a SPDX detection gap) | external DB or dev-only subchart/image | Notice if image is shipped; we do not ship it | Yes | Yes | Low | Do not bundle a DB image in release artifacts |

### 3.5 Docs theme

| Component | Version | License | Distributed as | Obligations | BSL now | GPLv3 at CD | Risk | Action |
|---|---|---|---|---|---|---|---|---|
| Hextra (Hugo theme, Go module) | v0.13.0 (latest, verified `gh api`) | MIT | built into the static docs site only | MIT notice in site/repo credit; the generated site includes theme CSS/JS and any bundled icons or fonts | Yes | OK | Low | `docs/go.mod` does not exist in this branch; when added, run the inventory over the theme's bundled assets (icons, fonts, FlexSearch) |
| Hugo extended | 0.170.1 | Apache-2.0 | build tool | none | Yes | OK | Low | none |

### 3.6 Container bases (the three `deploy/docker/Dockerfile.*` use the distroless base below, digest-pinned; the other rows are rejected alternatives)

Digests inspected on 2026-11-15.

| Component | Version / digest | License (SPDX) | Distributed as | Obligations | BSL now | GPLv3 at CD | Risk | Action |
|---|---|---|---|---|---|---|---|---|
| `gcr.io/distroless/static-debian13:nonroot` | `sha256:aafe9936...e3931` | Debian packages: `base-files` GPL-2+ (docs, licence texts, passwd; contains no GPL executables), `netbase` GPL-2, `ca-certificates` GPL-2+ and MPL-2.0 (the CA bundle), `media-types` ad-hoc, `tzdata` and `tzdata-legacy` public-domain; distroless itself Apache-2.0 | image layer | Ship Debian copyright files (present in `/usr/share/doc/*/copyright`, keep them); GPL here applies to packaging scripts/data, no GPL binaries, no busybox, no shell, no libc. Source for Debian packages is available from Debian (upstream is the distributor of these packages) | Yes | Yes (aggregation of data files, not linking) | Low | **Recommended base for `leasegate` and `leasegate-web`** |
| `nginxinc/nginx-unprivileged:alpine` | `sha256:b5047b9b...1e8e` (Alpine 3.24.2, nginx 1.31.7) | nginx BSD-2-Clause; musl MIT; **busybox GPL-2.0-only**; also `apk-tools`, `alpine-baselayout`, `libapk`, `scanelf`, `ssl_client` GPL-2.0-only; `libgcc`/`libstdc++`/`xz-libs`/`musl-utils` GPL-2.0-or-later (some with runtime exceptions); `geoip`, `libintl` LGPL-2.1+; `libidn2`, `libunistring` GPL-2.0+ OR LGPL-3.0+; `gettext-envsubst` GPL-3.0+; `ca-certificates` MPL-2.0 AND MIT; 71 apk packages | image layer | **GPL source-offer obligation** when we distribute the image (we would redistribute these binaries): offer corresponding source for busybox and every GPL package (or a written offer valid 3 years under GPL-2.0 s3b), keep licence texts, state that these are separate programs. Image contains a shell, curl and libs we never need | Yes with caveats (aggregation of separate GPL programs alongside BSL code is generally treated as mere aggregation, but each GPL component's source duty is ours once we redistribute the image) | GPL-2.0-only components are not GPLv3-compatible, but they are separate programs in the image, not linked with LeaseGate; no change to LeaseGate's change licence, still a documentation burden | **Medium** | **Flag.** Avoid, or accept and ship source offer in `THIRD_PARTY_NOTICES` |
| `caddy:alpine` | `sha256:003a9780...6836f` (caddy 2.11.9, Alpine, 32 apk packages, busybox 1.37.0) | Caddy Apache-2.0; same Alpine busybox GPL-2.0-only issue | image layer | same GPL duties as above | Yes with caveats | same | **Medium** | Same flag. Caddy static binary on distroless would avoid it (Caddy publishes no distroless image; build our own, plus Go module notices for Caddy's deps) |
| Go static file server (reusing `leasegate-headless` `net/http.FileServer`) on `distroless/static` | n/a | LeaseGate BUSL-1.1 + Go stdlib BSD-3 | image layer | Only distroless notices and our notices | Yes | Yes | **Low** | **Preferred alternative for `leasegate-web`**: no extra dependency, no GPL layer, nonroot, tiny. Must still send security headers, CSP, SPA fallback and long-cache for hashed assets |

## 4. Copyleft, unknown and noteworthy findings

### 4.1 Linked or bundled copyleft

1. **MPL-2.0: `github.com/riverqueue/river`, `.../riverdriver`, `.../riverdriver/riverpgxv5`, `.../rivershared`, `.../rivertype` (all v0.51.2).** Weak, file-level copyleft. Why it matters: obligations attach to River's own files if modified, and the binary distribution requires making River source available. Not an incompatibility with BSL or GPLv3 (MPL-2.0 s3.3 secondary license; no Exhibit B marker in source). Action: unmodified use, notice and source link in `THIRD_PARTY_NOTICES.md`, re-check the Exhibit B marker on upgrades.
2. **No** GPL, LGPL, AGPL, EPL, CDDL, **unknown** or **NOASSERTION** in the linked Go set or the bundled npm set.

### 4.2 Other flags

3. **Alpine busybox GPL-2.0-only (and other GPL apk packages) in a web image on `nginx-unprivileged:alpine`.** Redistribution of the image means GPL source-offer duties for those components; recommend avoiding by using `distroless/static` plus a Go static server (Caddy as second choice, but it also ships on Alpine upstream).
4. **MPL-2.0 `lightningcss` (dev only)**: not redistributed; shown for completeness. Note: lightningcss's Linux binary is MPL-2.0 and must never ship in an image.
5. **golangci-lint is GPL-3.0**: CI only. Do not vendor, bundle or release it.
6. **Debian `base-files`/`netbase`/`ca-certificates` in distroless**: GPL-licensed packaging files with no GPL executables; ship their copyright notices.
7. **`go.mod` lists modules that are not linked** (`goccy/go-json`, `segmentio/asm`, `decred/...secp256k1`, `dsig-secp256k1`); all are MIT/BSD/ISC-type per upstream but were not scanned because they are absent from the build. Re-run the inventory if imports change.
8. **Go version**: the toolchain `go 1.27.4` was used as pinned; the Go standard library licence notice belongs in release notices.

## 5. BSL parameters and owner approvals

### 5.1 Current committed values (`LICENSE`)

| Parameter | Value |
|---|---|
| License | Business Source License 1.1 (MariaDB template; SPDX `BUSL-1.1`) |
| Licensor | Arush Salil `<leasegate@aru.sh>` |
| Licensed Work | LeaseGate, (c) 2026 Arush Salil |
| Additional Use Grant | **None** |
| Change Date | 2030-11-15 |
| Change License | GNU General Public License version 3.0 (GPLv3) |

**Process note:** the owner instructed that `LICENSE` be committed (initial commit) **before** the spec's compliance gate (spec 12.3: "contingent on a dependency compliance gate"). This workstream found no technical blocker (not an automated compliance pass); the owner approved the licence on legal review on 2026-11-29 (ADR-0007 Accepted).

### 5.2 Owner approvals

Owner-confirmed on 2026-11-15 (see ADR-0007): items 1, 2, 3 and 5 (Licensor, Change Date, Additional Use Grant None, GPLv3) and item 6 (DCO sign-off, no CLA). Item 7 (legal review) approved by the owner on 2026-11-29. Item 4 (README wording): see README licence section. Original questions kept below for the record.


1. **Licensor identity:** confirm `Arush Salil <leasegate@aru.sh>` as licensor and that no employer, contractor or legal entity holds rights. Confirm the contact email is permanent and monitored (it is the commercial-licence contact).
2. **Change Date 2030-11-15:** spec text calls it "PROPOSED; owner must approve". BSL also converts at the fourth anniversary of the first public distribution of each version, whichever is earlier, so the effective date can be earlier than 2030-11-15 for early releases. Confirm that is intended.
3. **Additional Use Grant: None means no free third-party production use.** Anyone other than the Licensor needs a commercial licence for production until the Change Date. Confirm this is the intent, including for self-hosted internal production use at third-party companies. If free self-hosted production is wanted, an explicit Additional Use Grant or a different licence is needed.
4. **README and docs must state "source available, not open source"**, explain the Additional Use Grant consequence and link to `LICENSE`. Not part of this workstream's files (README owned elsewhere): **pending**.
5. **Change License GPLv3:** confirm GPLv3 (not GPLv2, AGPL, or Apache-2.0) as the conversion target. Note GPLv3 (not AGPL) leaves a network-service loophole for derivative SaaS after conversion.
6. **Contributor policy:** with an outside-contributions policy, a CLA or DCO plus inbound licence is needed or the Licensor cannot relicense or offer commercial licences for contributed code.
7. **Legal review** before public release (spec 12.3), including BSL wording and the River MPL source-offer approach.

### 5.3 Fallback order (no automatic switch)

If the audit finds a dependency or distribution conflict: first propose removal, replacement or isolation of the dependency; only then consider **GPLv3**, then **Apache-2.0**, in that order and only after documented evidence that the dependency graph and redistribution model allow it (spec 12.3). GPLv3 does not by itself resolve a dependency conflict. Any change needs an ADR and a matching update to `LICENSE`, README, docs, SBOM and release assets, and owner approval. Nothing here triggers a switch.

## 6. Recommended actions

1. Use `distroless/static-debian13:nonroot` for both images; serve the web bundle from a small Go static server rather than nginx/Caddy on Alpine.
2. Ship `THIRD_PARTY_NOTICES.md` (regenerated from final artifacts) in archives, the `leasegate-web` bundle, both images and the chart; include the Debian `copyright` files already in distroless.
3. Add River source-offer line and keep `NOTICE` files for go-oidc and go.yaml.in/yaml.
4. Add a CI step running `scripts/license-inventory.sh` that fails on any copyleft or unknown row not on an explicit allow-list (MPL-2.0 for River).
5. Re-run the inventory on the final images (Syft SPDX) and Hextra `docs/go.mod` once they exist; update this document.
6. Legal review done (owner-approved 2026-11-29); keep README wording in sync with section 5.2 item 4.
