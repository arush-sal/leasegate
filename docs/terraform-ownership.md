# Ownership evidence: discovery tag and admin selection (GATE-001, TF-001, TF-002)

Status: ACCEPTED owner decision 2026-11-15, recorded in `docs/adr/0012-ownership-discovery-tag-admin-selection.md`.
It replaces the Phase 0 proposal (Terraform `show -json` state-export pipeline, coverage attestations, state
freshness). **LeaseGate never reads, parses or ingests Terraform/OpenTofu state.**
TF-001 is the invariant; nothing here relaxes it: no grant, emergency, admin or expiry path may mutate a
protected resource or any edge touching one, whatever OPA says.

Spec refs: 4.2 (superseded evidence architecture), 8.1 (`protected_resources`), 9.5. Tests: T-01, T-02, T-29,
T-31; `internal/storage/postgres/guardstore_test.go` (classification matrix), `internal/guard/guard_test.go`.

## 1. Evidence sources

| Source | Who writes it | Where | Notes |
|---|---|---|---|
| Protect tag per approved scope | Admin, when approving a scope | `approved_provider_scopes.protect_tag_key`, `protect_tag_value` (required once `status='approved'`) | One key/value per provider scope (AWS account, EKS cluster, GitHub org) |
| Tag observation | Discovery jobs (`discover_scope` tick, one checkpointed `discover_one_scope` per scope) via `Provider.Discover` | `protected_resources.tag_protected`, `tag_evidence` (observed tags + digest), `observed_at` | Discovery never writes the admin selection |
| Admin selection | Admin (endpoint + UI in Phase 2; dev seed in Phase 1) | `protected_resources.admin_selection` = `MANAGEABLE` or `EXCLUDED`, `selected_by`, `selection_reason`, `selected_at` | CHECK: selection needs actor, time and a non-blank reason |
| Canonical parents | Discovery / catalog | `resources.parent_keys` (non-empty for `kind='edge'`) | Server-side only; callers never supply ownership (T-31) |

## 2. Classification and freshness

Derived at read time by `postgres.GuardStore` (not stored, because freshness depends on the clock):

| Class (guard enum) | Condition |
|---|---|
| protected (`PROTECTED_TF`) | Discovered resource carries the scope protect tag. Wins over any selection |
| eligible (`CONFIRMED_NON_TF`) | Discovered, no tag, admin-selected `MANAGEABLE`, observation fresh |
| unknown (`UNKNOWN`) | Anything else: never discovered, unselected, `EXCLUDED`, unknown key, read error |

| Rule | Value |
|---|---|
| Write allowed only on | eligible for the edge **and** every canonical parent |
| Freshness TTL | Guard TTL (`LEASEGATE_GUARD_EVIDENCE_TTL`, default and maximum 24h; raise only by ADR) and the row's own `ttl_seconds` (1..86400), whichever is shorter |
| Stale evidence | Blocks new grants and owned revokes (no provider call); reason `REVOKE_GUARD_DENIED` / `EVIDENCE_STALE` plus alert (T-02) |
| New resource discovered | `UNKNOWN` until an admin selects it `MANAGEABLE` |
| Admin/emergency/OPA override of protected | Impossible (Go guard, T-01, T-29) |
| Admin override of unknown | Not permitted: the only way to eligible is an explicit `MANAGEABLE` selection of an untagged resource |

## 3. Keys and parents

Key grammar (unchanged): `<provider>/<scope>/<kind>/<id...>`. IAM keys compare names case-insensitively and
store immutable IDs (IAM `unique_id`, GitHub numeric IDs) next to names in `resources.provider_ids`, so a
rename or recreate is detected and re-enters as `UNKNOWN`.

| Edge kind | Edge key | Canonical parents (`resources.parent_keys`) |
|---|---|---|
| IAM user managed policy | `aws/<acct>/iam/user-policy/<user>/<policy_arn>` | user, policy, account |
| IAM group membership | `aws/<acct>/iam/group-member/<group>/<user>` | group, user, account |
| IAM group / role managed policy | `aws/<acct>/iam/{group,role}-policy/<principal>/<policy_arn>` | group or role, policy, account |
| EKS access policy association | `aws/<acct>/eks/<region>/<cluster>/entry/<principal_arn>/assoc/<policy_arn>` | cluster, IAM user principal (`aws/<acct>/iam/user/<name>`); the access entry is checked separately (Phase 3, ADR-0017) |
| GitHub repository collaborator | `github/<org>/repo/<repo_id>/collab/<user_id>` | org, repo |
| GitHub team membership | `github/<org>/team/<team_id>/member/<user_id>` | org, team |
| GitHub temp team membership | `github/<org>/repo/<repo_id>/temp-team/<perm>/member/<user_id>` | org, repo |

AWS-managed policies (`arn:aws:iam::aws:policy/...`) are resources like any other: they must be discovered and
selected (or tagged-protected through their attachment's other parents).

## 4. Propagation rules

1. Edges are never tagged or selected (DB-enforced). An edge's class is the **worst** over its canonical
   parents; its `VerifiedAt` is the oldest parent observation. The guard also checks the edge key itself, which
   resolves through the same parents.
2. A protected parent (cluster, org, account, user, group, role, policy) protects **every** edge touching it,
   including edges that do not exist yet (strict scope, owner decision).
3. The caller's resource keys must equal the stored canonical parents as a set (`guard.ErrScopeMismatch`), so a
   caller cannot drop a protected parent from the check.
4. A broker-created temporary resource that later carries the tag becomes protected; its revocation then holds
   for review (`docs/grant-ownership.md` section 5).

## 5. Accepted residual risks

| Risk | Handling |
|---|---|
| A Terraform-managed resource is missing the tag | Protected only by the admin not selecting it; unselected = `UNKNOWN` = deny (ADR-0012, owner-accepted) |
| Tags are mutable | Removing the tag only drops protection at the next discovery; eligibility still needs an explicit admin `MANAGEABLE` selection |
| Exclusive/authoritative IaC resources (`aws_iam_group_membership`, `github_team_members`, ...) are not detected | Tag (or leave unselected) the parent; rule 2 then protects the whole edge set |
| Untaggable targets (IAM/EKS edges, GitHub teams) | Edges derive from parents; GitHub repos are protected by a custom property (`<key>=<value>`) or a topic (protect key `topic:<t>`), re-read before every write (ADR-0019); teams by admin selection only |
| EKS tags are local to the cluster resource | Tag the cluster or the access entry; associations derive from them |
| The access entry may not exist before a grant (the broker creates it), so it cannot be a canonical parent | Before any write the worker checks a present entry: STANDARD only; a broker-created entry (owner tag naming one of our EKS APPLY operations) must not carry the protect tag or be EXCLUDED; any other entry must be discovered, admin-selected MANAGEABLE, untagged and fresh. Revocation and entry deletion refuse a protect-tagged or EXCLUDED entry (ADR-0017) |

## 5a. Coexisting with IaC in the same account

Terraform-specific advice is labelled; CloudFormation and Pulumi have the same concerns (see
`docs/content/docs/install-on-eks-argocd.md`, "IaC coexistence").

- LeaseGate tag keys use the stable prefix `leasegate:` (`leasegate:owner`, `leasegate:operation-id`), written only to objects
  LeaseGate creates (broker policies, EKS access entries it creates). IAM users and roles are never tagged. Terraform:
  `ignore_tags { key_prefixes = ["leasegate:"] }` on the AWS provider. Pulumi: `ignoreChanges` / tag transformations.
- Exclusive resources revert LeaseGate grants. Terraform: `aws_iam_user_policy_attachments_exclusive`,
  `aws_iam_policy_attachment`, `aws_iam_group_membership` unless `lifecycle { ignore_changes = [users] }` (membership plus
  `ignore_changes = [users]` is the safe form). CloudFormation: drift detection and stack updates can revert out-of-band
  changes; do not manage the same membership or attachments in the stack. Pulumi: `ignoreChanges`.
- An IaC-created EKS access entry is never written unless admin-selected `MANAGEABLE` and untagged (`eksCheck`); the same
  scope already associated yields `ALREADY_HAS_ACCESS` with no write.
- Moving an edge (EKS access entry/association, IAM group membership, IAM user managed-policy attachment) to LeaseGate:
  remove it from IaC and apply first, then grant through LeaseGate; otherwise IaC conflicts (`ResourceInUse`) or reverts the grant.
- Pick a protect tag your IaC does not put on parent resources (for example the cluster). If it is present on a parent,
  every grant in that scope is denied; the worker warns and sets `leasegate_scope_parent_protected`, and
  `leasegate doctor` warns (fails in production only if the scope also has requestable catalog entries). Tagging a whole
  cluster or account on purpose is valid: mark the scope `protected_by_design: true` to silence the warning and gauge.

## 6. Open questions for the owner

Decided (owner, 2026-11-15): strict scope, rule 2. Still open:

1. Q1: one fixed tag convention for every scope (for example `leasegate:protect=true`) or a per-scope key/value?
2. Q2: who may perform admin selection, and is a second reviewer required (two-person rule via the
   `configuration` entrypoint, Phase 2)?
