<div align="center">

<a href="https://github.com/arush-sal/leasegate"><img src=".github/assets/logo.svg" alt="LeaseGate logo" width="200" height="200"></a>

# LeaseGate

**Time-bound access. Verified control.**

[![Go](https://img.shields.io/badge/go-1.27-00ADD8?logo=go)](go.mod)
[![Tests](https://github.com/arush-sal/leasegate/actions/workflows/test.yml/badge.svg)](https://github.com/arush-sal/leasegate/actions/workflows/test.yml)
[![Security](https://github.com/arush-sal/leasegate/actions/workflows/security.yml/badge.svg)](https://github.com/arush-sal/leasegate/actions/workflows/security.yml)
[![Release](https://github.com/arush-sal/leasegate/actions/workflows/release.yml/badge.svg)](https://github.com/arush-sal/leasegate/actions/workflows/release.yml)
[![Docs](https://github.com/arush-sal/leasegate/actions/workflows/docs.yml/badge.svg)](https://arush-sal.github.io/leasegate/)
[![License: BUSL-1.1](https://img.shields.io/badge/license-BUSL--1.1-blue)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/arush-sal/leasegate.svg)](https://pkg.go.dev/github.com/arush-sal/leasegate)
[![Container](https://img.shields.io/badge/ghcr.io-arush--sal%2Fleasegate-informational?logo=docker)](https://github.com/arush-sal/leasegate/pkgs/container/leasegate)
[![Helm](https://img.shields.io/badge/helm-oci%3A%2F%2Fghcr.io%2Farush--sal%2Fcharts-0F1689?logo=helm)](deploy/helm/leasegate)

[Documentation](https://arush-sal.github.io/leasegate/) |
[Install](#install) |
[Quick start](#quick-start) |
[Architecture](#how-it-works) |
[Security](#security) |
[Releases](https://github.com/arush-sal/leasegate/releases) |
[License](#license)

</div>

LeaseGate is a self-hosted service for time-bound, policy-driven access requests and approvals for AWS IAM, Amazon EKS and
GitHub. People request access for a limited time, approvers decide, an embedded OPA policy and a deny-by-default guard
check every change, and a worker grants and revokes it, recording state only after reading the provider back. Built with Go,
OPA, Dex and PostgreSQL.

**Status: pre-release (`v0.1.0-rc.1`, published).** Real AWS IAM, Amazon EKS and GitHub providers exist and are opt-in
(`LEASEGATE_PROVIDERS_MODE`, per-provider enablement); they are tested against fakes, LocalStack and kind, and the real-sandbox
validation gates (`tests/sandbox/README.md`) are still pending, so treat live use as a staged rollout. Slack and Jira intake
are implemented but optional; Slack needs a public HTTPS URL (see [Slack](docs/content/docs/install-on-eks-argocd.md#slack)).

## Install

Latest pre-release: [`v0.1.0-rc.1`](https://github.com/arush-sal/leasegate/releases/tag/v0.1.0-rc.1) (or build from source
with `make build`; see [docs](docs/content/docs/install.md)). Each release ships:

- Binaries: `leasegate` (UI embedded) and `leasegate-headless` (API only), plus the `leasegate-web` static bundle.
- OCI images: `ghcr.io/arush-sal/leasegate` (`-embedded`, `-headless` tags) and `ghcr.io/arush-sal/leasegate-web`.
- Helm chart: `oci://ghcr.io/arush-sal/charts/leasegate`.
- `checksums.txt` and SPDX SBOMs, Sigstore signatures (cosign) and GitHub build provenance; see
  [release verification](docs/content/docs/release-verification.md).

The LeaseGate binary does **not** include Dex or PostgreSQL. Run them as separate deployments.

## Quick start

Local mock environment, no cloud credentials (needs Docker, Go and Node):

```sh
make setup
make dev     # PostgreSQL 18.7, Dex, Mailpit in Docker, migrate, seed, API + worker (fake AWS/EKS/GitHub), Vite dev server
```

Open `http://localhost:5173`, choose **Sign in with SSO** and log in as `alice@example.com` (requester, approver, admin),
`bob@example.com` (requester) or `carol@example.com` (read-only auditor), password `password`. Ports, users and a walk
through every flow are in [setup](docs/content/docs/setup.md); `scripts/dev.sh down` removes the dev stack.

For Kubernetes, `deploy/helm/leasegate` takes the database URL and OIDC client secret as references to existing Secrets
(placeholders in `ci/demo-values.yaml`), never inline values. Production mode refuses the mock provider, so a Phase 1 build
cannot be run in production.

## How it works

```mermaid
flowchart LR
  U[Web UI] --> API[Go API]
  API --> D[Dex / OIDC]
  API --> OPA[Embedded OPA decision]
  API --> PG[(PostgreSQL: state, audit, outbox, River)]
  PG --> W[Worker]
  W --> G[Guard]
  G --> P[Providers: IAM / EKS / GitHub]
```

Requests come from the web UI, the API, and optionally Slack and Jira intake.

## Build modes

| Mode | Command | Output |
|---|---|---|
| Embedded UI | `make build-embedded` | `dist/leasegate` |
| Standalone UI | `make build-standalone` | `dist/leasegate-headless` and `dist/leasegate-web_<version>.tar.gz` |

Subcommands: `leasegate serve | worker | migrate | doctor | version`.

## Components

| Path | Purpose |
|---|---|
| `cmd/leasegate`, `cmd/leasegate-web` | Binary and static web server |
| `internal/domain`, `internal/guard` | Lifecycle contract and deny-by-default guard |
| `internal/policy`, `policies/` | Embedded OPA and Rego |
| `internal/auth`, `internal/httpserver` | OIDC sessions, roles and HTTP |
| `internal/jobs`, `internal/audit` | River worker, outbox and hash-chained audit |
| `internal/providers` | Provider contract; mock, AWS IAM, EKS and GitHub adapters |
| `internal/storage`, `migrations/` | PostgreSQL store and Goose migrations |
| `apps/web`, `deploy/helm` | Web UI and Helm chart |

## Configuration

Environment variables named `LEASEGATE_<UPPER_SNAKE_PATH>`; any value may come from `<NAME>_FILE` for secrets. Defaults fail
closed and `LEASEGATE_ENV` defaults to `production`. See the [setup guide](docs/content/docs/setup.md).

## Security

- Terraform-managed targets are protected only through an admin-configured discovery tag and admin resource selection. LeaseGate does not read Terraform state.
- A resource is changed only if it is discovered, admin-selected as manageable, not tag-protected and its evidence is fresh; otherwise it fails closed.
- `ACTIVE` and `REVOKED` are recorded only after verification. Revoking an assignment does not end provider sessions already issued.
- Report vulnerabilities per [SECURITY.md](SECURITY.md). Details: [security docs](docs/content/docs/security/_index.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Commits need a DCO sign-off and a GPG signature.

## FAQ

**Is it ready for production?** Not yet recommended. `v0.1.0-rc.1` is a published release candidate with real, opt-in
AWS IAM, EKS and GitHub providers; production mode rejects the mock provider. Real-sandbox gates are pending, so start
with a staged rollout. See [Install on EKS with ArgoCD](docs/content/docs/install-on-eks-argocd.md).

**Does it support Slack or Jira?** Yes, both are optional. Slack uses the HTTP commands/interactivity endpoints, so it needs a
Slack-reachable public HTTPS URL; Socket Mode is not supported yet. Leave Slack disabled if you do not need it.

## License

Business Source License 1.1 ([LICENSE](LICENSE)) with `Additional Use Grant: None`: third-party **production** use is not
permitted for free before the Change Date (2030-11-15), when the work converts to GPLv3. Non-production use is allowed. Third-party
dependency licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[docs/license-risk-matrix.md](docs/license-risk-matrix.md).
