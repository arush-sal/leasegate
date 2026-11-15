# ADR-0012: Ownership evidence from a discovery tag and admin selection (no Terraform state)

- Status: Accepted (owner decision, 2026-11-15)
- Supersedes: spec 4.2 evidence architecture, GATE-001 Terraform state exports, TF-002 evidence design,
  and the Phase 0 proposal in `docs/terraform-ownership.md` sections 1, 2, 5 and 6 (state-export pipeline)
- Requirements: TF-001 (unchanged invariant), TF-002, GATE-001, T-01, T-02, T-29, T-31
- Evidence: `migrations/00002_scopes_resources.sql`, `internal/storage/postgres/guardstore.go`,
  `internal/storage/postgres/guardstore_test.go`

## Decision

LeaseGate does **not** ingest, parse or read Terraform (or OpenTofu) state. Protection comes only from:

1. **Discovery tag.** Each approved provider scope has an admin-configured protect tag
   (`approved_provider_scopes.protect_tag_key` / `protect_tag_value`, required once the scope is approved).
   A discovered resource carrying that tag is protected (`protected_resources.tag_protected`).
2. **Admin selection.** An admin marks discovered resources `MANAGEABLE` or `EXCLUDED`
   (`protected_resources.admin_selection`, with `selected_by`, a non-blank reason and `selected_at`, all
   enforced by a CHECK).

A key is mutation-eligible only if it is discovered **and** admin-selected `MANAGEABLE` **and** not
tag-protected **and** its observation is fresh. The tag wins over selection. Everything else (never
discovered, unselected, `EXCLUDED`, stale, unreadable) fails closed.

Classification is derived at read time by `postgres.GuardStore` (freshness is time-dependent, so nothing is
stored as a class):

| Evidence | `guard.TerraformStatus` | Guard result |
|---|---|---|
| tag present (any selection) | `PROTECTED_TF` | `ErrProtectedTerraform` |
| no tag, `MANAGEABLE`, observed within TTL | `CONFIRMED_NON_TF` (`VerifiedAt = observed_at`) | allow (other guards still apply) |
| no tag, `MANAGEABLE`, observation older than the guard TTL or the row `ttl_seconds` | stale | `ErrEvidenceStale` |
| no tag, unselected or `EXCLUDED`; no row; unknown key | `UNKNOWN` | `ErrOwnershipUnknown` |

The guard enum names (`PROTECTED_TF`, `CONFIRMED_NON_TF`, `UNKNOWN`) are kept to avoid churn; they now mean
protected / eligible / unknown.

**Edges** (IAM attachments, memberships, EKS associations, GitHub collaborator/team edges) are never tagged
or selected (DB-enforced: `protected_resources` rows must reference a `resources` row of kind `resource`).
An edge's class is the worst over its canonical parents (`resources.parent_keys`, which the guard also uses
to reject caller-narrowed scopes), and its `VerifiedAt` is the oldest parent observation. A protected parent
(cluster, org, account, user, group, policy) therefore protects every edge touching it (strict scope).

Discovery (W3) writes only the tag observation (`tag_protected`, `tag_evidence`, `observed_at`); it never
writes `admin_selection`. The admin selection endpoint and UI arrive with the `configuration` OPA entrypoint
in Phase 2; Phase 1 has schema and dev seed only.

## Consequences

- No Terraform state parsing work exists anywhere in Phase 1. GATE-001 becomes "prove discovery-tag +
  selection classification"; TF-002 is this design.
- **Accepted residual risk (owner):** a Terraform-managed resource that is missing the tag is protected only
  by the admin not selecting it. The default for anything unselected is `UNKNOWN` = deny, so the failure mode
  of a missing tag is an admin selection mistake, not a silent default.
- Tags are mutable: anyone able to remove the tag in the provider can unprotect a resource at the next
  discovery, but it still needs an explicit admin `MANAGEABLE` selection to become eligible.
- Exclusive/authoritative Terraform resources (for example `aws_iam_group_membership`,
  `github_team_members`) are no longer detected automatically. Their parents must carry the tag (or stay
  unselected) for their edge sets to stay protected.
- Untaggable targets: IAM/EKS edges derive from parents; GitHub teams have no tags or custom properties
  (repositories have custom properties/topics). The GitHub tag mechanism is decided in Phase 4; until then
  GitHub eligibility is admin selection only.
- OPA still never treats tags as proof by itself: OPA receives the guard's snapshot, and the Go guard enforces
  the classification above independent of policy (TF-001, T-01, T-29).
