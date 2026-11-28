# Phase 0 completion report

Date: 2026-11-15. Branch: `phase-0` (integration), base `master` (`3bb6902`, init commit).
Not pushed: the planned remote `github.com/arush-sal/leasegate` does not exist yet.

## Recommendation

**GO for Phase 0 technical exit, CONDITIONAL.** Every local spike and packaging proof
passes from a clean tree, the internal adversarial review and the Codex review findings
are fixed and independently verified. Phase 1 must NOT start until the owner authorizes it
and answers the open decisions below. Sandbox gates GATE-001..005 remain PENDING; nothing
in this phase proves real AWS/EKS/GitHub/Google behavior.

## Scope and requirement IDs

Spikes (local proof only): OPA-001..003, GATE-006, TF-001 (guard), SEC-003 (owned revoke
guard), CORE-006, OPS-001, ID-001, ID-002, REL-001, REL-002 (packaging only).
Documented, pending sandbox: IAM-*, EKS-*, GH-*, GATE-001..005, TF-002, CORE-005.
Per-ID status: `docs/requirements.md`.

## What was built

| Workstream | Result | Key files |
|---|---|---|
| A OPA + Go guard | Rego v1 `request`/`emergency`/`admin`, deny by default, strict json/v2 decision decoding, every failure -> `DENY_POLICY_ERROR`. Independent Go guard (no OPA import): TF evidence for server-side canonical edge parents (caller keys must match exactly), freshness TTL, no writes onto existing edges, admin role from trusted actor + role freshness (5 min), reason required, emergency 3600s cap, two-sided duration validation. Allow-all policy still blocked for TF target, preexisting GitHub membership, EKS scope mismatch (spec 7.5). Owned-revocation path works with OPA down (T-24) | `internal/policy`, `internal/guard`, `policies/`, ADR-0002 |
| B UI dual build | One Vite source, `build:embedded` / `build:standalone`, byte-identical deterministic bundles; `leasegate` (`-tags embedded_ui`) and `leasegate-headless`; SPA fallback cannot shadow `/api`, `/auth`, `/health*`, `/metrics` (incl. encoded / case / `//` variants); security headers; server timeouts; parity tests | `apps/web`, `internal/webui`, `internal/httpserver`, ADR-0003 |
| C River OSS | Transactional enqueue, crash rescue, retry/backoff, permanent-error cancel, unique jobs, River-independent SQL overdue detector, discarded-job surfacing. Revoke worker: Go guard before any provider call, provider readback (`VerifyRevoke`) before `REVOKED` (T-26) | `internal/jobs`, `tests/integration/river`, ADR-0004 |
| D Identity | OIDC confidential client (PKCE S256, state, nonce, constant-time compare), Dex connector pinning, ASCII-only email match, empty allowlists deny, groups claim ignored, privileged roles never served stale; mock issuer + real local Dex v2.46.1 code flow | `internal/auth`, ADR-0005 |
| E/F Research | Provider capability matrix (IAM 13, EKS 12, GitHub 19, Google/Dex 6 operations), TF ownership evidence design, grant ownership model, sandbox plan, reference repo comparison | `docs/*.md`, `tests/sandbox/README.md` |
| G Release | GoReleaser v2.20.2 snapshot (both binary IDs, 6 platforms, web bundle, checksums, SPDX SBOMs, `dockers_v2` multiarch), distroless images pinned by digest, Helm chart both `frontend.mode`s, release manifest binding SHA + policy digest + image IDs | `.goreleaser.yaml`, `deploy/`, `Makefile`, `scripts/`, ADR-0006 |
| H License | Inventory from real lockfiles, risk matrix, draft notices, canonical BSL 1.1 LICENSE with owner-approved parameters | `docs/license-risk-matrix.md`, `THIRD_PARTY_NOTICES.md`, ADR-0007 |

## Test commands and exit codes

See `docs/validation-log.md` (final run section) for the clean-tree run on the final
`phase-0` commit. Summary: `npm ci`, `go mod verify`, `make test`, `test-embedded`,
`test-policy`, `test-integration`, `lint`, `security`, `build`, `build-chart`,
`release-proof` all exit 0.

## Provider API actions performed

**None.** No AWS, EKS, GitHub, Google or Slack/Jira calls with credentials. Only public
read-only `gh api` GETs against the reference repo `arush-sal/gt7-telemetry-collector`.
Local Docker only: `postgres:18.7`, `ghcr.io/dexidp/dex:v2.46.1`, distroless bases; all
containers removed. Nothing pushed to any registry.

## OPA policy revision and guard results

Bundle digest `sha256:06f0926f6fe98566f8ad75a3b59ec17adc34ae925f90560662476d1aaa66928a`
(Go `policy.Digest` == `scripts/policy-digest.sh`, enforced by test; `leasegate version`
exits 1 on mismatch with the build-time value). `opa test` 24/24, Regal 0 violations.

## Security findings and accepted exceptions

- Internal 7-dimension adversarial review (122 agents): 57 findings -> 29 confirmed (2/2 verifiers), 15 plausible (1/2), 13 refuted; plus
  5 extra completeness-critic findings. All 49 non-refuted dispositioned and fixed (commits `6527f74`, `c6581bf`,
  `c1940e7`, `c11b602`, `cbfac96`), each fix set approved by an independent verifier.
- Accepted exception (owner-approved 2026-11-15, expires 2027-02-15): osv-scanner ignores
  GO-2026-6905, GO-2026-6225, GO-2026-5932 in build-tool modules only (`tools/**/osv-scanner.toml`).
  App `go.mod` and npm lockfile scan clean; govulncheck clean.
- go-jose bumped 4.1.4 -> 4.1.9 (3 GHSAs).

## Independent review (Codex)

Codex CLI 0.164.0, `codex exec -s read-only`, exit 0, reviewed `master..phase-0` at
`65f56d6`. Verdict at that point: **NO-GO**. Findings and resolution:

| # | Sev | Finding | Resolution |
|---|---|---|---|
| 1 | HIGH | Guard checked TF evidence only for caller-supplied resource keys | FIXED `e3cddde`: store-owned canonical edge parents, exact-set match (`ErrScopeMismatch`), policy input from canonical set |
| 2 | HIGH | Revoke worker skipped guard and marked REVOKED on nil error | FIXED `5e9994e`: guard first, `VerifyRevoke` readback, REVOKED only when absent (T-26 test) |
| 3 | MED | ADR-0005 claimed decision-time role re-evaluation | FIXED `e3cddde`: `ErrRoleStale` for emergency/admin when `GroupsVerifiedAt` zero/future/>5min; ADRs corrected |
| 4 | MED | Release manifest not bound to recorded image digests; arm64 label-only | FIXED `10582e4`: image ID must equal `dist/artifacts.json`; per-image `executed` flag (arm64 `false` on this host, no qemu) |
| 5 | MED | Phase report missing; vuln count wrong; security red | FIXED: this report; count corrected; exception approved |
| 6 | LOW | NVM failure suppressed; manifest recorded `.nvmrc` not actual node | FIXED `10582e4` |
| 7 | LOW | nil `*Authorizer` panics | FIXED `e3cddde` |

Codex fixes were verified by independent adversarial verifiers (approve, mutation-tested).
A Codex re-review of the fixes was not run (one Codex review per phase).

## Known limits and remaining low-severity notes (tracked, not blocking)

- Guard-denied revocations (including transient ownership-store errors) are held, not
  auto-retried; overdue detector flags them for an operator (fail closed by design).
- `dist/artifacts.json` is the manifest's trust anchor and is not itself checksummed;
  release signing (Cosign) is Phase 6 scope.
- arm64 binaries/images built but never executed; Helm chart never installed on a cluster;
  no browser E2E; `worker`/`migrate`/`doctor` subcommands are stubs.
- A few defense-in-depth branches lack direct tests (verifier notes in fix workflow).
- golangci-lint is GPL-3.0: CI-only, must never be shipped.

## ADRs

0001 default branch `master` (owner) | 0002 embedded OPA v1/rego | 0003 UI build modes |
0004 River OSS (Proposed, owner approval needed) | 0005 Dex/Google identity |
0006 release packaging | 0007 BSL 1.1 (parameters owner-approved; legal review pending).

## Spec contradictions and refinements found

- `opa fmt --check` does not exist (OPA 1.22.4): use `opa fmt --list --fail`.
- `policy_revision` is set by Go, not by Rego output.
- Dex does not forward Google `hd`; domain restriction = Dex `hostedDomains` + Go email-domain allowlist.
- Dex `sub` encodes the connector ID; store issuer + sub + upstream ID.
- EKS `AssociateAccessPolicy` on an existing policy overwrites scope; `DeleteAccessEntry` cascades.
- Adding a non-member to a GitHub team sends an org invitation (conflicts GH-017): membership check required before every add.
- Shared broker edges: proposed outcome `RELEASED_SHARED` distinct from `REVOKED` (owner decision).
- River OSS periodic jobs are not durable; discarded jobs deleted after 7 days by default; rescue floor ~15-45s.

## Owner decisions recorded this phase

Default branch `master`; handoff docs never committed; tools via `go.mod` tool directive;
BSL parameters (Licensor Arush Salil <leasegate@aru.sh>, Additional Use Grant None
intended, Change Date 2030-11-15, Change License GPLv3); DCO sign-off; osv-scanner
exceptions for 3 build-tool advisories.

## Blockers and explicit next-phase gate

Owner must decide before Phase 1:
1. Authorize Phase 1.
2. Terraform scope: does a TF-managed cluster/org/account protect every edge inside it; does attaching a TF-managed IAM policy to a non-TF user count as touching a protected resource (current strict default: yes to both).
3. Round 38 ambiguous shared revocation: default (hold, critical overdue, alert) CONFIRMED by the owner 2026-11-29; still open: accept `RELEASED_SHARED` / `RELEASED_TO_EXTERNAL` outcomes?
4. Stale TF evidence at expiry: hold revoke (proposed) or proceed?
5. Approve ADR-0004 (River OSS, no Pro).
6. Repository creation + visibility, GitHub Actions allow-list setup (8 third-party actions from reference), Pages.
7. Sandbox inputs for GATE-001..005 (`tests/sandbox/README.md`): AWS account, EKS cluster, GitHub org + App, Google Workspace tenant, TF state exports, written mutation authorization.
8. Legal review of BSL 1.1 distribution.
