# Terraform ownership evidence (GATE-001, TF-001)

Status: PROPOSED evidence architecture. No Terraform state was read in Phase 0 (none
was supplied, no backend credentials exist). Sources accessed 2026-11-15.
TF-001 is the invariant; nothing here relaxes it. Where a rule is ambiguous the strict
reading is the default and is listed as an owner question.

Spec refs: 4.2, 8.1 (`protected_resources`), 9.5, 17. Tests: T-01, T-02, T-03, T-11, T-29, T-31.

## 1. Evidence pipeline

| Step | Who / where | Action | Output |
|---|---|---|---|
| 1 | Owner (or owner-authorized CI with read-only backend creds) | Per workspace: `terraform show -json > ws.json` (or `tofu show -json`) | Full JSON; **contains sensitive values in plain text** [T2][T6] |
| 2 | Same host, before transfer | Sanitize: keep `mode == "managed"` resources whose `type` is in section 3; keep only identifying attributes listed there; drop everything else | `ws.sanitized.json` |
| 3 | Owner | Write manifest per workspace: workspace name, backend locator, AWS account ID + region(s) per provider alias, GitHub org per provider alias, `format_version`, `terraform_version`, export time, optional `lineage`/`serial` | `manifest.json` |
| 4 | Owner | Coverage attestation: "these N workspaces are every IaC root that manages AWS account A / GitHub org O / cluster C" + reviewer + date | signed statement |
| 5 | LeaseGate admin import (read-only) | Verify digest, resolve names to immutable provider IDs by read-only API, derive resource and edge keys, apply exclusivity propagation (section 4) | `protected_resources` rows |
| 6 | LeaseGate | Never runs `plan`/`apply`, never writes state, never holds backend write creds | - |

Why `show -json`: it is the documented versioned interface (`format_version` "1.0" since
Terraform 1.1.0; major bump for breaking changes) [T1]. The raw state file is "subject to
change in new Terraform versions" and must not be parsed as a contract [T3]. Resource
`address` is documented as opaque [T1]; keys are built from `type` + `values`.

Reasons an owner export is preferred over LeaseGate reading backends directly:
`show -json` without a file reads the latest backend snapshot (backend read creds) [T2];
raw state holds secrets in plaintext [T2]; OpenTofu state encryption makes state
unreadable without the key [T6].

Recursive extraction (owner-side, read-only):

```sh
jq 'def mods: ., (.child_modules[]? | mods);
    [.values.root_module | mods | .resources[]? | select(.mode=="managed")
     | {type, name, index, values}]' ws.json
```

## 2. Classification and freshness

| Class | Condition (all must hold) |
|---|---|
| `PROTECTED_TF` | Key appears in any ingested workspace, directly or via section 4 propagation |
| `CONFIRMED_NON_TF` | Key absent from all ingested workspaces AND a coverage attestation (step 4) covers its account/org/cluster AND every covering workspace export is fresh AND name-to-ID resolution succeeded |
| `UNKNOWN` | Anything else: no attestation, stale export, ingestion/parse error, unresolvable name, ambiguous provider alias, encrypted/unreadable state, resource managed by other IaC (CloudFormation, CDK, Pulumi) not covered by an equivalent export |

| Rule | Proposed default |
|---|---|
| Write allowed only on | `CONFIRMED_NON_TF` for the edge **and** every parent resource key |
| Freshness TTL | 24h per workspace export (configurable down, not up without ADR) |
| Stale or missing evidence | Block write; request refresh (T-02) |
| New resource discovered (not in last import) | `UNKNOWN` until next import |
| `lineage` change or `serial` decrease for a workspace | `UNKNOWN` for that workspace until reviewer re-attests |
| Admin/emergency/OPA override of `PROTECTED_TF` | Impossible (Go guard, T-01, T-29) |
| Admin override of `UNKNOWN` | Not permitted (spec 4.2 GH-016: unknown TF status stays blocked) |
| Data sources (`mode == "data"`) | Ignored: confer neither protection nor non-protection |

## 3. Resource type mapping

Key grammar (proposed): `<provider>/<scope>/<kind>/<id...>`. IAM names compared
case-insensitively; GitHub and IAM keys store immutable IDs (IAM `unique_id`, GitHub
numeric IDs) next to names so renames/recreates are detected. AWS account and GitHub
org are not always present in resource values (edges without ARNs; GitHub provider
`owner` lives in provider config) and come from the manifest; if one workspace uses
several aliases for different accounts/orgs and the resource cannot be attributed,
the key is `UNKNOWN`.

Import ID formats and exclusivity from provider docs [T4][T5].

| TF type | Identifying `values` | Resource key(s) protected | Edge key(s) protected | Exclusive / authoritative scope |
|---|---|---|---|---|
| `aws_iam_user` | `name`, `arn`, `unique_id` | `aws/<acct>/iam/user/<name>` | all edges of the user (TF-001 "assignments involving") | - |
| `aws_iam_group` | `name`, `arn`, `unique_id` | `aws/<acct>/iam/group/<name>` | all memberships + policy edges of the group | - |
| `aws_iam_role` | `name`, `arn`, `unique_id`, `managed_policy_arns`, `inline_policy` | `aws/<acct>/iam/role/<name>` | all policy edges + assume-eligibility edges targeting the role | `managed_policy_arns` / `inline_policy` (deprecated) take exclusive management of that policy type |
| `aws_iam_policy` | `arn` | `aws/<acct>/iam/policy/<arn>` | every attachment edge of that policy (any principal) | - |
| `aws_iam_user_policy_attachment` | `user`, `policy_arn` | - | `.../iam/user-policy/<user>/<policy_arn>` | non-exclusive (import `user/policy_arn`) |
| `aws_iam_group_policy_attachment` | `group`, `policy_arn` | - | `.../iam/group-policy/<group>/<policy_arn>` | non-exclusive |
| `aws_iam_role_policy_attachment` | `role`, `policy_arn` | - | `.../iam/role-policy/<role>/<policy_arn>` | non-exclusive |
| `aws_iam_policy_attachment` | `policy_arn`, `users`, `groups`, `roles` | - | **every** attachment edge of `policy_arn` account-wide, listed or not | **EXCLUSIVE across the account** for the policy [T4] |
| `aws_iam_group_membership` | `group`, `users` | - | **every** membership edge of `group` | **EXCLUSIVE for the group** [T4] |
| `aws_iam_user_group_membership` | `user`, `groups` | - | `.../iam/group-member/<group>/<user>` for listed groups | non-exclusive (import `user/group1/group2`) |
| `aws_iam_user_policy_attachments_exclusive` | `user_name`, `policy_arns` | - | every managed-policy edge of the user | **EXCLUSIVE for the user** |
| `aws_iam_group_policy_attachments_exclusive` | `group_name`, `policy_arns` | - | every managed-policy edge of the group | **EXCLUSIVE for the group** |
| `aws_iam_role_policy_attachments_exclusive` | `role_name`, `policy_arns` | - | every managed-policy edge of the role | **EXCLUSIVE for the role** |
| `aws_iam_user_policy` / `_group_` / `_role_policy` (inline) | principal, `name` | - | `.../iam/<kind>-inline/<principal>/<name>` | non-exclusive |
| `aws_iam_{user,group,role}_policies_exclusive` | principal, `policy_names` | - | every inline-policy edge of the principal | **EXCLUSIVE for the principal** |
| `aws_eks_cluster` | `name`, `arn`, `access_config` | `aws/<acct>/eks/<region>/<cluster>` | see Q1 (strict default: whole cluster protected) | `bootstrap_cluster_creator_admin_permissions` creates an entry TF does not list |
| `aws_eks_access_entry` | `cluster_name`, `principal_arn` | `.../eks/<region>/<cluster>/entry/<principal_arn>` | all associations on that entry | - (import `cluster:principal_arn`) |
| `aws_eks_access_policy_association` | `cluster_name`, `principal_arn`, `policy_arn`, `access_scope` | - | `.../entry/<principal_arn>/assoc/<policy_arn>` | - (import `cluster#principal#policy`); its parent entry is also treated as protected (an entry delete cascades) |
| `github_repository` | `name`, `full_name`, `repo_id` | `github/<org>/repo/<repo_id>` | all collaborator, invitation and team-repo edges of the repo | - |
| `github_repository_collaborator` | `repository`, `username`, `permission` | - | `github/<org>/repo/<repo_id>/collab/<user_id>` (+ its invitation) | non-authoritative (import `repo:username`) |
| `github_repository_collaborators` | `repository`, `user[]`, `team[]` | - | **every** user and team collaborator edge of the repo | **AUTHORITATIVE for the repo, users and teams** [T5] |
| `github_team` | `id`, `slug`, `node_id` | `github/<org>/team/<team_id>` | all membership and team-repo edges of the team, plus child teams (inheritance) | - |
| `github_team_membership` | `team_id`, `username`, `role` | - | `github/<org>/team/<team_id>/member/<user_id>` | non-authoritative (import `teamid:username`) |
| `github_team_members` | `team_id`/`team_slug`, `members[]` | - | **every** membership edge of the team | **AUTHORITATIVE for the team** [T5] |
| `github_team_repository` | `team_id`, `repository`, `permission` | - | `github/<org>/team/<team_id>/repo/<repo_id>` | non-authoritative |
| `github_team_sync_group_mapping` | `team_slug` | - | every membership edge of the team | authoritativeness NOT FOUND in docs; treat as authoritative (IdP + TF managed) |
| `github_team_settings` | team | `github/<org>/team/<team_id>` | as `github_team` | - |
| `github_membership` | `username`, `role` | - | `github/<org>/member/<user_id>` | org-membership edge only (writes already OUT-OF-SCOPE, GH-017/018) |
| Any other type in an AWS/GitHub workspace touching IAM/EKS/GitHub access (e.g. module-generated resources of the types above) | - | Modules expand to the types above in state; unknown access-related types -> `UNKNOWN` for their scope | - | - |

## 4. Propagation rules

1. A `PROTECTED_TF` resource key protects every edge that has it as an endpoint (TF-001: "or any associated access assignment").
2. An exclusive/authoritative resource protects the **whole edge set of its parent**, including edges that do not exist yet: a broker-added edge would be touching TF-managed state and would be removed on the next apply.
3. AWS-managed policies (`arn:aws:iam::aws:policy/...`) are never TF resources, but their attachment edges can still be protected by rules 1-2 (e.g. an exclusive `aws_iam_policy_attachment` for that ARN).
4. A broker-created temporary resource later found in TF state (adopted/imported) becomes `PROTECTED_TF`; revocation then holds (grant-ownership section 5, A2).

## 5. Why tags alone are insufficient

| Reason | Detail |
|---|---|
| Edges have no tags | IAM policy attachments, group memberships, EKS policy associations and GitHub collaborator/team edges carry no tags; TF-001 is mostly about edges |
| GitHub has no resource tags | Topics/descriptions are free text |
| Tags are mutable | Anyone with tag permissions can remove a "managed-by" tag and unlock a resource |
| Absence proves nothing | TF does not require tags; untagged TF resources are common |
| Tags do not express exclusivity | Exclusive resources (section 3) protect edges that do not yet exist |
| EKS tags are local | "Tags don't propagate to any other cluster or AWS resources" (CreateAccessEntry API) |

Tags may be shown as a hint in the admin UI; they never produce `CONFIRMED_NON_TF`.

## 6. What Phase 0 cannot measure

| Metric (spec 2, 17) | Needs | Status |
|---|---|---|
| Count of desired IAM users/groups/roles/policies that are `PROTECTED_TF` | Owner state exports + coverage attestation + read-only IAM inventory | NOT MEASURED - no exports, no credentials |
| Count of protected IAM edges vs total | Same + `ListAttachedUserPolicies`/`ListGroupsForUser` inventory | NOT MEASURED |
| EKS clusters/entries/associations protected | Exports + `ListAccessEntries` per registered cluster + Q1 decision | NOT MEASURED |
| GitHub repos/teams protected; repos under `github_repository_collaborators`; teams under `github_team_members` | Exports + read-only org inventory | NOT MEASURED |
| Resources managed by non-Terraform IaC | Owner statement | NOT MEASURED |

Owner-side counting once exports exist (read-only, local):

```sh
jq 'def mods: ., (.child_modules[]? | mods);
    [.values.root_module | mods | .resources[]? | select(.mode=="managed") | .type]
    | group_by(.) | map({type: .[0], count: length})' ws.json
```

## 7. Open questions for the owner

1. Q1: Does a TF-managed `aws_eks_cluster` (or `github_organization_settings`, or the AWS account itself) make every access edge inside it protected? Strict default: yes for the cluster, which would make EKS grants impossible on TF-created clusters. Needs an explicit owner ruling recorded as an ADR; the default stays strict until then.
2. Q2: Does attaching a TF-managed `aws_iam_policy` to a non-TF user count as an "assignment involving" a TF resource? Strict default: yes (rule 1).
3. Q3: Which workspaces/backends exist, who exports them, and on what schedule (TTL)?
4. Q4: Is any target access managed by CloudFormation/CDK/Pulumi/other tooling?
5. Q5: Is OpenTofu state encryption in use?

## Sources (accessed 2026-11-15)

- [T1] https://developer.hashicorp.com/terraform/internals/json-format
- [T2] https://developer.hashicorp.com/terraform/cli/commands/show ("any sensitive values in Terraform state will be displayed in plain text"); https://developer.hashicorp.com/terraform/language/state/sensitive-data; https://developer.hashicorp.com/terraform/cli/commands/state/pull
- [T3] https://developer.hashicorp.com/terraform/language/state ("the state format is subject to change in new Terraform versions")
- [T4] https://github.com/hashicorp/terraform-provider-aws/tree/main/website/docs/r (`iam_policy_attachment`, `iam_group_membership`, `iam_user_group_membership`, `iam_*_policy_attachment(s)_exclusive`, `iam_*_policies_exclusive`, `iam_role`, `eks_access_entry`, `eks_access_policy_association`, `eks_cluster`)
- [T5] https://github.com/integrations/terraform-provider-github/tree/main/docs/resources (`repository_collaborator(s)`, `team`, `team_membership`, `team_members`, `team_repository`, `team_sync_group_mapping`, `membership`)
- [T6] https://opentofu.org/docs/cli/commands/show/; https://opentofu.org/docs/language/state/encryption/
