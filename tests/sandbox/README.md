# Sandbox validation plan (GATE-001..005)

**Every gate below is PENDING AUTHORIZATION.** Nothing here has been run. No
credentials, accounts, clusters, organizations or tenants were available in Phase 0.
Read-only steps also need the owner to supply read-only credentials for an isolated
sandbox; mutation steps additionally need **separate written authorization** naming
the account/org/cluster, principals, operations and cleanup owner.

Operation and test IDs refer to `docs/provider-capability-matrix.md` (I*, K*, H*, D*)
and spec 14.2 (T-xx). Ownership rules: `docs/grant-ownership.md`,
`docs/terraform-ownership.md`.

## 0. Rules for every gate

| Rule | Detail |
|---|---|
| Target guard | First command of every session proves the target is the allowlisted sandbox (`aws sts get-caller-identity`, `gh api /installation/repositories`); abort on mismatch |
| No production | Sandbox account/org/cluster must be isolated and named in the authorization |
| Evidence record | Per step: UTC time, environment ID (redacted where sensitive), CLI/API version, exact command, exit code, `sha256sum` of output, observed vs expected |
| Fixtures | Only fixtures created for the test, or pre-existing ones the owner lists as disposable |
| Cleanup proof | Read-only listing after cleanup showing every fixture absent; attach to evidence |
| Stop condition | Any unexpected change to a non-fixture object: stop, record, notify owner |

## GATE-001 Terraform ownership detection (resources + edges) - PENDING AUTHORIZATION

Owner inputs:

| Input | Purpose |
|---|---|
| List of every TF/OpenTofu workspace + backend covering the sandbox account, org, cluster | Coverage attestation |
| Sanitized `terraform show -json` exports + manifest (account, region, org per alias) | Ingestion |
| TF-managed fixtures: `aws_iam_user`, `aws_iam_group` with `aws_iam_group_membership` (exclusive), a policy under `aws_iam_policy_attachment` (exclusive), `aws_eks_access_entry` + association, `github_repository` with `github_repository_collaborators`, `github_team` with `github_team_members` | Positive protection cases |
| Matching non-TF fixtures of each kind | `CONFIRMED_NON_TF` path |

Read-only steps (owner runs export; LeaseGate only reads files and APIs):

```sh
terraform show -json > ws.json                       # owner, per workspace
jq 'def mods: ., (.child_modules[]? | mods);
    [.values.root_module | mods | .resources[]? | select(.mode=="managed") | .type]
    | group_by(.) | map({type: .[0], count: length})' ws.json
aws sts get-caller-identity
aws iam list-attached-user-policies --user-name <user>
aws iam list-groups-for-user --user-name <user>
aws iam get-group --group-name <group>
aws eks list-access-entries --cluster-name <cluster>
gh api --method GET "/repos/<org>/<repo>/collaborators?affiliation=direct" --paginate
gh api --method GET "/orgs/<org>/teams/<team>/members" --paginate
```

Pass criteria: every TF fixture and every edge under an exclusive/authoritative
resource classified `PROTECTED_TF`; non-TF fixtures `CONFIRMED_NON_TF` only with
attestation; removing attestation or aging past TTL yields `UNKNOWN` and blocks (T-01,
T-02). Affected-inventory counts reported (spec 2).

Mutation steps needing written authorization: broker attempts against each TF fixture
must be **refused by the Go guard before any provider call** (verify with CloudTrail /
GitHub audit log that no write call was made). No write to TF fixtures is ever authorized.

## GATE-002 IAM attach/remove, group membership, role trust - PENDING AUTHORIZATION

Owner inputs: sandbox account ID + region; broker IAM principal with least-privilege
policy scoped to fixtures and `/leasegate/` path; test users U1, U2 (no keys needed
except for the STS test user); test group G; non-TF customer managed policy P;
roles R-acct (trust delegates to account root), R-user (trust names U1 directly),
R-deny (trust excludes U1); STS test credentials for U1; cleanup authorization.

Read-only steps:

```sh
aws sts get-caller-identity
aws iam get-user --user-name U1
aws iam list-attached-user-policies --user-name U1
aws iam list-groups-for-user --user-name U1
aws iam get-group --group-name G
aws iam get-role --role-name R-acct --query 'Role.{Trust:AssumeRolePolicyDocument,Max:MaxSessionDuration,Id:RoleId}'
aws iam get-role --role-name R-user --query 'Role.AssumeRolePolicyDocument'
aws iam list-attached-role-policies --role-name R-acct
aws iam simulate-principal-policy --policy-source-arn arn:aws:iam::<acct>:user/U1 \
  --action-names sts:AssumeRole --resource-arns arn:aws:iam::<acct>:role/R-acct
aws iam list-policies --scope Local --path-prefix /leasegate/
aws iam list-roles --path-prefix /leasegate/
```

Mutation steps (separate written authorization):

| Step | Op | Observe | Tests |
|---|---|---|---|
| M1 | `attach-user-policy` U1/P, then repeat | Second-call behavior (docs silent); readback latency | T-04, T-05 |
| M2 | `detach-user-policy` U1/P, then repeat | Error on absent edge (docs silent) | T-26 |
| M3 | `add-user-to-group` U1/G twice; `remove-user-from-group` twice | Idempotency, latency | T-04, T-05 |
| M4 | Pre-attach P to U2 manually; broker request for U2/P | No owned edge, no removal at expiry | T-04 |
| M5 | Broker eligibility for R-acct, R-user, R-deny | R-user = preexisting access (observed); R-deny = no usable access claim | T-06 |
| M6 | U1 assumes R-acct; broker removes eligibility | Session still valid until expiry; measure; UI exposure estimate | T-08 |
| M7 | `create-policy` / `create-role` under `/leasegate/`; delete | Delete preconditions; readback absence | T-07 |

Cleanup proof: M-series list commands show P detached, G membership removed,
`/leasegate/` policies and roles empty.

## GATE-003 EKS access entries and association scope - PENDING AUTHORIZATION

Owner inputs: account, region, sandbox cluster name (registered), `authenticationMode`;
test role ARNs: P-new (no entry), P-ext (owner-created entry with `AmazonEKSViewPolicy`
namespace `team-a`); namespaces `team-a`, `team-b`; optional kubeconfig + credentials
for P-new for functional check; cleanup authorization.

Read-only steps:

```sh
aws sts get-caller-identity
aws eks describe-cluster --name <cluster> --query 'cluster.accessConfig'
aws eks list-access-entries --cluster-name <cluster>
aws eks describe-access-entry --cluster-name <cluster> --principal-arn <P-ext>
aws eks list-associated-access-policies --cluster-name <cluster> --principal-arn <P-ext>
aws eks list-access-policies
```

Mutation steps (separate written authorization; only P-new entries created by the test):

| Step | Op | Observe | Tests |
|---|---|---|---|
| E1 | `create-access-entry --type STANDARD` P-new; repeat | Duplicate error code; readback latency | T-12 |
| E2 | `associate-access-policy` View, namespace `team-a` | `associatedAt`, `modifiedAt`; readback | T-09 |
| E3 | Re-associate same ARN on **P-new** with `team-b` | Confirms upsert/scope replacement (F-1) and timestamp changes | T-10 |
| E4 | Broker request for P-ext (existing entry) with new policy ARN | Entry preserved; only distinct association added | T-09 |
| E5 | Broker request for P-ext View with `team-b` | Blocked, no call | T-10 |
| E6 | `disassociate-access-policy`; readback | Absence latency | T-12, T-26 |
| E7 | Second association on P-new, then `delete-access-entry` | Confirms cascade (F-2) | T-12 |
| E8 | `kubectl auth can-i` as P-new credentials (not `--as`) | Supplementary functional check | T-09 |

Cleanup proof: `list-access-entries` shows no P-new entry; P-ext entry and associations
identical to pre-test snapshot (diff hashes).

## GATE-004 GitHub App, invitations, teams, org policy - PENDING AUTHORIZATION

Owner inputs: sandbox org + plan (Free/Team/GHEC/EMU); GitHub App installed with
Metadata:read, Administration:write, Members:write (and per-step reduced sets for the
permission matrix); installation ID; repos R1, R2; users U1 (org member, not
collaborator), U2 (not org member), U3 (existing direct read collaborator);
existing team T-ext with extra repo; parent/child teams; synced/IdP team if GHEC/EMU;
org settings (base permission, outside collaborator policy, team creation policy).

Read-only steps:

```sh
gh api --method GET /installation/repositories            # with installation token
gh api --method GET /orgs/<org> --jq '{plan: .plan.name, default_repository_permission, members_can_create_teams}'
gh api --method GET "/repos/<org>/R1/collaborators?affiliation=direct" --paginate
gh api --method GET /repos/<org>/R1/collaborators/U3/permission --jq '{permission, role_name}'
gh api --method GET /repos/<org>/R1/invitations
gh api --method GET /orgs/<org>/memberships/U1 --jq .state
gh api --method GET /orgs/<org>/teams/T-ext/memberships/U1
gh api --method GET /orgs/<org>/teams/T-ext/repos --paginate
gh api --method GET /orgs/<org>/teams/T-ext/teams
gh api --method GET /orgs/<org>/teams/T-ext/team-sync/group-mappings   # GHEC only
gh api --method GET /orgs/<org>/custom-repository-roles
```

Mutation steps (separate written authorization):

| Step | Op | Observe | Tests |
|---|---|---|---|
| G1 | PUT collaborator U1 on R1 | Expect 204 direct add; readback | T-23 |
| G2 | PUT collaborator U2 on R1 | Expect 201 + invitation ID; no ACTIVE until accepted | T-13 |
| G3 | U2 accepts / declines / lets expire (human); broker cancels during accept | Acceptance detection; accept-after-cancel rollback | T-13, T-14 |
| G4 | Broker request U3 write on R1 | Blocked, no call (no upgrade) | T-15 |
| G5 | PUT on a test-created collaborator with new permission | Confirms silent permission change (F-5) | T-15 |
| G6 | Team membership PUT U1 on T-ext; DELETE | Readback states; extra-repo warning | T-16, T-17 |
| G7 | Team membership PUT for U2 (non-member) - **only in a disposable org, explicit authorization** | Confirms org invitation side effect (F-4); then cancel org invite | T-20 |
| G8 | Create temp team (installation token); add repo; add U1; delete | Whether any maintainer auto-added; cleanup | T-22 |
| G9 | Delete parent temp team with temp child | Confirms cascade (F-6) | T-22 |
| G10 | Repeat G1/G6/G8 with each reduced App permission set | Exact 403 matrix | T-21 |
| G11 | Org policy blocks outside collaborators; PUT for U2 | Blocked status + admin notice | T-21 |

Cleanup proof: direct collaborators, invitations and temp teams list equal pre-test
snapshot; U3 permission unchanged.

## GATE-005 Google groups and GitHub identity binding - PENDING AUTHORIZATION

Owner inputs: Workspace/Cloud Identity domain + edition; test users (in-domain,
out-of-domain Workspace, consumer account); groups: direct, nested same-domain,
nested cross-domain; service account with DWD (Dex: only
`admin.directory.group.readonly`; LeaseGate: `admin.directory.group.member.readonly`);
impersonated user with Groups Reader role; Dex OAuth client; GitHub test accounts.

Read-only steps (token from the authorized service account):

```sh
curl -sS -H "Authorization: Bearer $TOKEN" \
  "https://admin.googleapis.com/admin/directory/v1/groups/<group>/hasMember/<user>"
curl -sS -H "Authorization: Bearer $TOKEN" \
  "https://admin.googleapis.com/admin/directory/v1/groups?userKey=<user>"
gh api --method GET /user --jq '{id, login}'               # test user's own token
```

| Step | Check | Expected | Tests |
|---|---|---|---|
| A1 | Login via Dex with each test user | Out-of-domain and consumer rejected | T-31 |
| A2 | `hasMember` for nested same-domain and cross-domain | Same-domain true; cross-domain error -> deny | T-28 |
| A3 | Dex without service account configured | Groups empty; Go denies admin/approver | T-28 |
| A4 | Remove user from group (owner action), refresh session | Group change reflected at refresh/next check | T-28 |
| A5 | Cloud Identity `checkTransitiveMembership` (if premium edition) | Works or 403 recorded | - |
| A6 | GitHub link flow; rename test GitHub login | Binding holds by numeric ID | T-31 |

Mutation steps needing authorization: DWD grant and OAuth client registration (owner
admin actions); group membership changes in A4 (owner-performed). LeaseGate performs
no Google writes (D6 OUT-OF-SCOPE).
