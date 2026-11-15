# ADR-0007: Retain BSL 1.1 pending legal review

- Status: Proposed (Phase 0; owner and legal approval pending). Not a compliance pass.
- Requirements: spec 1.1 license policy, 6.2, 12.3, 12.5 item 7
- Evidence: `docs/license-risk-matrix.md`, `THIRD_PARTY_NOTICES.md` (DRAFT), `scripts/license-inventory.sh`

## Context

`LICENSE` (BUSL-1.1; Licensor Arush Salil; Licensed Work LeaseGate; Additional Use Grant None; Change Date
2030-11-15; Change License GPLv3) was committed on the owner's instruction **before** the spec's
dependency compliance gate (spec 12.3). This ADR records that gate's Phase 0 result and keeps the choice
open to legal review. The author of this ADR is not a lawyer.

## Decision

Keep BUSL-1.1 as the licence of LeaseGate's original source, provisionally, because the Phase 0
inventory found no technical blocker:

- 38 linked Go modules: MIT 20, Apache-2.0 6, BSD-3-Clause 6, MPL-2.0 5 (River), MIT AND Apache-2.0 1 (`go.yaml.in/yaml/v3`, dual-licensed; ship both texts and its NOTICE). No GPL/LGPL/AGPL/EPL/CDDL,
  no unknown licence.
- 8 bundled npm packages: MIT 7, Apache-2.0 1. No copyleft, no unknown.
- Apache-2.0 and MIT/BSD are compatible with GPLv3 at the Change Date; MPL-2.0 is GPL-compatible through its
  secondary-license clause and River files carry no "Incompatible With Secondary Licenses" notice.
- Dex and PostgreSQL are separate services, not linked.

Fallback order stays GPLv3, then Apache-2.0, and only after documented evidence of a conflict and after
removal, replacement or isolation was considered. **There is no automatic switch.** Any change needs a new ADR
and updates to `LICENSE`, README, docs, SBOMs and release assets.

## Notes and consequences

- BSL is **source available, not open source**. With `Additional Use Grant: None`, third parties may not
  use LeaseGate in production before the Change Date (or the earlier fourth anniversary of a version's first
  public release) without a commercial licence. README and docs must say so (owner approval pending).
- River (MPL-2.0): use unmodified, keep notices, offer River source (upstream tag). Never modify River files
  without publishing them under MPL-2.0.
- Third-party code keeps its own licence; `THIRD_PARTY_NOTICES.md` ships with every artifact. The Change
  License covers only LeaseGate's original code.
- Web image: do not use `nginx-unprivileged:alpine` (busybox and other GPL-2.0-only packages bring GPL
  source-offer duties). Prefer `distroless/static-debian13` plus a Go static server.
- Dev tools such as golangci-lint (GPL-3.0) are CI-only and must never be redistributed.
- Owner decisions (2026-11-15): `Additional Use Grant: None` is intended (no free third-party
  production use before conversion). Contributor policy is DCO sign-off (`git commit -s`), no CLA.
- Owner confirmed (2026-11-15): Licensor `Arush Salil <leasegate@aru.sh>`, Change Date 2030-11-15,
  Change License GPLv3 (not AGPL). All committed LICENSE parameters are owner-approved.
- `LICENSE` was corrected on 2026-11-15 to the verbatim canonical BSL 1.1 text (mariadb.com/bsl11 / SPDX
  BUSL-1.1); an earlier copy had reworded covenants and lacked the Change Date covenant. Only the Parameters
  block is project-specific and no parameter value changed. Legal review should confirm this.
- Still open: README "source available, not open source" wording (Phase 1 README), legal review,
  final SBOM-based audit of release images.
- Re-run `scripts/license-inventory.sh` and Syft SPDX on final images and the docs site before release.
