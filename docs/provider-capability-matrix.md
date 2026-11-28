# Provider capability matrix (Phase 0)

Status: documentation research only, sources accessed 2026-11-15. **No operation in
this file was executed against a real AWS account, EKS cluster, GitHub organization or
Google tenant.** No credentials were used. Every "supported" row is
`SUPPORTED-PENDING-SANDBOX` until the matching gate in `tests/sandbox/README.md` passes.

Classification legend:

| Class | Meaning |
|---|---|
| `SUPPORTED-PENDING-SANDBOX` (SPS) | Docs show a safe path under the listed preconditions; needs sandbox proof before writes are enabled |
| `UNSAFE` | Docs show the call can alter or remove access the broker does not own, or touches protected/system objects; Go must refuse it |
| `UNVERIFIED` | Docs silent or contradictory on a safety-relevant behavior; blocked until sandbox evidence |
| `OUT-OF-SCOPE` | Excluded by spec (IAM-005, GH-017, GH-018, EKS-002, etc.) |

Common to every write row (not repeated): TF-001 guard (`docs/terraform-ownership.md`)
must return fresh `CONFIRMED_NON_TF` for the edge and all parent resources (T-01, T-02);
ownership and revocation follow `docs/grant-ownership.md`; no row ever marks a grant
ACTIVE or REVOKED from an HTTP status alone (CORE-005).

Quotes below are short excerpts; several were obtained through a summarizing fetch tool
and must be re-read verbatim during sandbox prep (marked `(paraphrase?)`).

---

## 1. AWS IAM (GATE-001, GATE-002)

| # | Operation | API call | Required permission | Read-only verification readback | Idempotency / eventual consistency | Ownership proof (absent before write) | Revocation readback | Class | Gate | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| I1 | Inventory principals/policies | `ListUsers`, `GetUser`, `ListGroups`, `GetGroup`, `ListRoles`, `GetRole`, `ListPolicies`, `GetPolicyVersion` | `iam:List*`/`iam:Get*` on those resources | n/a (read) | Eventually consistent [A1] | Capture unique IDs (AIDA/AROA/AGPA/ANPA) [A5]; recreated same-name principal gets new ID, treat as new | n/a | SPS | GATE-001 | T-30 |
| I2 | Attach existing managed policy to user | `AttachUserPolicy` | `iam:AttachUserPolicy` | `ListAttachedUserPolicies(user)` contains ARN | Behavior when already attached NOT FOUND IN DOCS [A3]; quota 10 per user (max 20) [A2]; retry readback until present (EC) [A1] | ARN absent in `ListAttachedUserPolicies` under edge lock | `ListAttachedUserPolicies` lacks ARN, repeated until stable | SPS | GATE-001 | T-04, T-05, T-07, T-26 |
| I3 | Detach broker-owned user policy | `DetachUserPolicy` | `iam:DetachUserPolicy` | as I2 | Error when not attached NOT FOUND IN DOCS (only generic `NoSuchEntity`) [A3] | Assignment `broker_created` + last ref | as I2 | SPS | GATE-001 | T-05, T-26 |
| I4 | Add user to existing group | `AddUserToGroup` | `iam:AddUserToGroup` | `ListGroupsForUser(user)` / `GetGroup(group)` | Already-member behavior NOT FOUND IN DOCS; max 10 groups per user, not adjustable [A2] | Group absent in `ListGroupsForUser`; approver shown group's full attached + inline policies | `ListGroupsForUser` lacks group | SPS | GATE-001 | T-04, T-05 |
| I5 | Remove broker-owned membership | `RemoveUserFromGroup` | `iam:RemoveUserFromGroup` | as I4 | as I4 | last ref | as I4 | SPS | GATE-001 | T-05, T-26 |
| I6 | Attach policy to existing group or existing role | `AttachGroupPolicy`, `AttachRolePolicy` | n/a | n/a | n/a | Changes access of every other member / role session | n/a | UNSAFE | GATE-001 | T-04 |
| I7 | Existing-role assumption eligibility | Attach broker policy allowing `sts:AssumeRole` on role ARN (I2) after reading trust via `GetRole` | `iam:GetRole` + I2 perms | Decode URL-encoded `AssumeRolePolicyDocument` [A4]; `SimulatePrincipalPolicy` for `sts:AssumeRole` (advisory) | Trust policy stores principal ID, not ARN [A5] | Trust must allow the account/root (delegating to identity policy). If trust names the user directly, same-account access already exists without any identity policy [A6] -> observed, not owned | I2 readback; STS residual (I12) | SPS | GATE-002 | T-06, T-08 |
| I8 | Edit trust of existing role | `UpdateAssumeRolePolicy` | n/a | n/a | n/a | Trust is potentially externally owned (spec 4.4) | n/a | UNSAFE | GATE-002 | T-06 |
| I9 | Create temporary broker policy | `CreatePolicy` (path `/leasegate/`), `CreatePolicyVersion` | `iam:CreatePolicy` scoped to `arn:aws:iam::<acct>:policy/leasegate/*` | `GetPolicy`, `GetPolicyVersion` content hash | Not idempotent (name collision error) | Name absent before create; content hash recorded | `DeletePolicy` only after detaching from all principals and deleting non-default versions [A3]; `GetPolicy` -> NoSuchEntity | SPS | GATE-002 | T-07 |
| I10 | Create temporary broker role | `CreateRole` (path `/leasegate/`, low `MaxSessionDuration`), `AttachRolePolicy` to that role only | `iam:CreateRole`, `iam:AttachRolePolicy`, `iam:DeleteRole` scoped to `role/leasegate/*` | `GetRole`, `ListAttachedRolePolicies` | MaxSessionDuration 1-12h [A2]; role quota 20 managed policies (max 25) | Name absent before create | `DeleteRole` fails unless inline/managed/instance-profile removed first [A3]; `GetRole` -> NoSuchEntity; STS residual (I12) | SPS | GATE-002 | T-06, T-08 |
| I11 | Policy simulation | `SimulatePrincipalPolicy`, `SimulateCustomPolicy` | `iam:SimulatePrincipalPolicy`, `iam:SimulateCustomPolicy` (action names not verified in Service Authorization Reference) | n/a | Does not fetch resource policies; no RCPs; not for assumed-role callers; may differ from live (VPC endpoints, role chaining) [A7] | n/a | n/a | SPS (advisory only, `UNVERIFIED_SCOPE` when uncertain) | GATE-002 | T-07 |
| I12 | Invalidate existing role sessions | `PutRolePolicy` `AWSRevokeOlderSessions` (deny with `aws:TokenIssueTime`) [A8] | n/a | n/a | Write to the role; affects every session holder | n/a | n/a | OUT-OF-SCOPE (IAM-005) | GATE-002 | T-08 |
| I13 | Credentials (access keys, login profile), inline user policies | `CreateAccessKey`, `CreateLoginProfile`, `PutUserPolicy` | n/a | Inline policies read-only for effective-scope review | n/a | n/a | n/a | OUT-OF-SCOPE | - | - |

Phase 2 implementation status (2026-11-15, ADR-0015): I1-I5, I7, I9 and I11 are implemented in
`internal/providers/awsiam` and verified only against an in-memory fake and, optionally, LocalStack 4.14
(`make test-aws-local`); no real AWS call was made. Every row stays `SUPPORTED-PENDING-SANDBOX` until
GATE-001/GATE-002 pass. I6, I8, I12 and I13 have no code path (the adapter's client interface lacks those
calls). I10 (broker-created roles) is deferred. Behavior chosen where docs are silent: I2/I4 read back
before writing and never call the write on an existing edge; I3/I5 treat `NoSuchEntity` as already absent.

STS residual exposure (I7, I10): docs describe revocation only via an explicit deny on the
role [A8]; they do not state that removing `sts:AssumeRole` or deleting a role ends live
sessions (NOT FOUND IN DOCS). Proposed display: "assignment removed (verified); sessions
issued before T may remain valid until T + role MaxSessionDuration (role chaining: 1h)".
Whether user-direct edges (I2/I4) have any residual beyond IAM propagation is UNVERIFIED.

Sources (accessed 2026-11-15):
[A1] https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html#troubleshoot_general_eventual-consistency
[A2] https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
[A3] https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachUserPolicy.html, .../API_DetachUserPolicy.html, .../API_DeleteRole.html, .../API_DeletePolicy.html
[A4] https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRole.html
[A5] https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html ("the new user has a new principal ID that does not match the ID stored in the trust policy")
[A6] https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-basics.html ("If either the identity-based policy or the resource-based policy within the same account allows the request ... the request is still allowed"); https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_terms-and-concepts.html
[A7] https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulatePrincipalPolicy.html; https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html
[A8] https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html

---

## 2. Amazon EKS access entries and policy associations (GATE-001, GATE-003)

Constraints from docs:

- Access entries require cluster `authenticationMode` = `API` or `API_AND_CONFIG_MAP`; `CONFIG_MAP` has none. Enabling the access-entry method is one-way [E1].
- "An IAM principal can't be included in more than one access entry"; principal cannot be changed; deleting and recreating the IAM principal (same ARN) breaks the entry because EKS stores the role/user ID [E2].
- Types: `STANDARD`, `EC2_LINUX`, `EC2_WINDOWS`, `FARGATE_LINUX`, `EC2`, `HYBRID_LINUX`, `HYPERPOD_LINUX`; type cannot change. Access policies attach only to `STANDARD` [E3]. EKS auto-creates entries for managed node groups/Fargate and may bootstrap a cluster-creator admin entry [E2][E4].
- "you can only associate each policy to an access entry once"; re-running `AssociateAccessPolicy` with a new scope **changes the scope** [E3]. The call is an upsert, not create-only.
- Namespace scope supports wildcards (`dev-*`); EKS does not confirm namespace existence [E3].
- `DeleteAccessEntry` automatically deletes all its associations [E5].
- Entry create/update is eventually consistent ("several seconds") [E2]; association propagation NOT FOUND IN DOCS.
- `kubectl auth can-i --list` does not show access-policy permissions and `--as` impersonation evaluates RBAC only [E6].

| # | Operation | API call | Required permission | Read-only verification readback | Idempotency / eventual consistency | Ownership proof | Revocation readback | Class | Gate | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| K1 | Cluster eligibility | `DescribeCluster` | `eks:DescribeCluster` | `accessConfig.authenticationMode` in {API, API_AND_CONFIG_MAP}; account/region match registry | n/a | n/a | n/a | SPS | GATE-003 | T-11 |
| K2 | Change authentication mode | `UpdateClusterConfig --access-config` | n/a | n/a | One-way, cluster-wide [E1] | n/a | n/a | OUT-OF-SCOPE | GATE-003 | - |
| K3 | Inventory entries | `ListAccessEntries`, `DescribeAccessEntry`, `ListAssociatedAccessPolicies`, `ListAccessPolicies` | `eks:List*`, `eks:DescribeAccessEntry` | n/a (read) | EC several seconds [E2] | Record type, principal ID, `createdAt`, associations | n/a | SPS | GATE-001 | T-09, T-11 |
| K4 | Create `STANDARD` entry for allowlisted principal | `CreateAccessEntry` (type STANDARD, no `kubernetesGroups`, default username) | `eks:CreateAccessEntry` (condition key `eks:accessEntryType` documented [E2]) | `DescribeAccessEntry` | `ResourceInUseException` listed but trigger not documented [E7]; EC [E2] | `DescribeAccessEntry` -> ResourceNotFound | Only via K8 | SPS | GATE-003 | T-09, T-12 |
| K5 | Use existing entry (external/admin-created) | none (preserve) | n/a | K3 | n/a | Observed, never owned | Never deleted | SPS (read-only reuse) | GATE-003 | T-09 |
| K6 | Associate policy ARN not yet on entry | `AssociateAccessPolicy` | `eks:AssociateAccessPolicy` | `ListAssociatedAccessPolicies`: ARN + exact scope; `associatedAt` >= op intent time | Upsert semantics [E3]; no conditional write | ARN absent (any scope) in `ListAssociatedAccessPolicies` under edge lock. Post-write: `associatedAt` earlier than intent => pre-existing association was overwritten => critical alert (detection, not prevention) | K7 readback | SPS | GATE-003 | T-09, T-12 |
| K6b | Associate when same ARN already present (any scope, including identical) | `AssociateAccessPolicy` | n/a | n/a | Would replace existing scope [E3] | Edge present -> no write | n/a | UNSAFE | GATE-003 | T-10 |
| K7 | Disassociate broker-owned association | `DisassociateAccessPolicy` | `eks:DisassociateAccessPolicy` | `ListAssociatedAccessPolicies` lacks ARN | NOT FOUND whether retry on absent errors | last ref; live scope equals recorded | ARN absent, repeated until stable | SPS | GATE-003 | T-12, T-26 |
| K8 | Delete broker-created entry | `DeleteAccessEntry` | `eks:DeleteAccessEntry` | `DescribeAccessEntry` -> ResourceNotFound | Cascades to all associations [E5] | broker-created, type STANDARD, zero associations at delete time (any external association => hold) | ResourceNotFound | SPS | GATE-003 | T-12, T-26 |
| K9 | Modify/delete non-STANDARD, node, Fargate, creator-bootstrap, or TF-protected entry | any write | n/a | n/a | n/a | n/a | n/a | UNSAFE | GATE-001 | T-11 |
| K10 | Set/edit `kubernetesGroups`, username | `UpdateAccessEntry` | n/a | n/a | Binds to RBAC groups (EKS-002 adjacent) | n/a | n/a | OUT-OF-SCOPE | - | - |
| K11 | Overlapping namespace scopes with wildcards | scope comparison in Go | n/a | n/a | Wildcard overlap semantics not specified in docs | Exact literal match required for reuse; any other overlap => block | n/a | UNVERIFIED | GATE-003 | T-10 |
| K12 | Functional check | `kubectl auth can-i` as test principal with real credentials (not `--as`) | sandbox test role | Supplementary only | `--list` omits access-policy perms [E6] | n/a | n/a | SPS (optional) | GATE-003 | T-09 |

Sources (accessed 2026-11-15):
Phase 3 implementation (2026-11-15, fakes only; GATE-003 PENDING-SANDBOX; ADR-0017): K1, K3-K8 are
implemented in `internal/providers/eks` over the narrow `eks.API` (no `Update*` call, so K2 and K10 are
unreachable); K9 holds because only IAM user principals parse as keys and a non-STANDARD entry is a permanent
refusal; K11 holds because scopes are literal namespaces compared exactly (`Scope.Equal`). K6 overwrite
detection uses the `AssociateAccessPolicy` response (`associatedAt` != `modifiedAt` => the upsert hit an
existing association => NOOP_ALREADY_PRESENT, held AMBIGUOUS_OWNERSHIP), which is clock-independent; that the
real API keeps `associatedAt` and bumps `modifiedAt` on an upsert is UNVERIFIED until the sandbox run. K8 never
holds on an external association: the entry is simply kept and reported `EKS_ENTRY_RETAINED`. K12 is not run.

[E1] https://docs.aws.amazon.com/eks/latest/userguide/grant-k8s-access.html ("Once the access entry method is enabled, it cannot be disabled.")
[E2] https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html
[E3] https://docs.aws.amazon.com/eks/latest/userguide/access-policies.html ("If you later want to change the scope of an associated access policy, run the previous command again with the new scope.")
[E4] https://docs.aws.amazon.com/eks/latest/APIReference/API_AccessConfigResponse.html; https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html
[E5] https://docs.aws.amazon.com/eks/latest/userguide/deleting-access-entries.html ("the associations are automatically deleted")
[E6] https://docs.aws.amazon.com/eks/latest/userguide/access-policies.html (kubectl notes) (paraphrase?)
[E7] https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateAccessEntry.html; https://docs.aws.amazon.com/eks/latest/APIReference/API_AssociateAccessPolicy.html

---

## 3. GitHub collaborators, invitations, teams (GATE-001, GATE-004, GATE-005)

GitHub App permissions required (from [G9]): repository **Metadata: read** (collaborator
list/check/permission); repository **Administration: read** (list invitations) and
**write** (collaborator PUT/DELETE, invitation PATCH/DELETE, team-repo PUT/DELETE);
organization **Members: read** (teams, team memberships, org membership, team-repo GET,
webhooks `member`/`membership`/`team`) and **write** (team create/delete, team membership
PUT/DELETE). [G9] lists team-repo PUT/DELETE under both Administration write and Members
read "with additional permissions" -> require both. Members: write also enables org
membership PUT/DELETE (org invite/removal), and Administration: write covers repository
settings broadly; Go must allowlist endpoints because App permissions cannot be narrowed
per endpoint.

Key semantics:

- Collaborator `PUT` returns `201` when an invitation is created; `204` when the user is an existing collaborator, an org member added individually, or a member of a collaborator team; for an existing collaborator a different `permission` changes it "with no other indication that the permission level changed" [G1]. EMU users are added directly without invitation [G1][G7].
- 50 invitations per repo per 24h; role must be >= org base permission (422 otherwise) [G1].
- `GET .../collaborators/{u}/permission` is **effective** (repo, teams, org, enterprise) and returns `role_name` incl. custom roles [G1]. Direct edges must be read via `collaborators?affiliation=direct`.
- Collaborator `DELETE` also cancels outstanding invitations; base permissions can still grant access [G1].
- Repo invitation expiry period NOT FOUND for repo invites (7 days documented for org invitations and, in GHEC billing docs, for outside-collaborator invites) [G2]. Broker applies its own timeout (default 24h, `LEASEGATE_JOBS_INVITE_TTL`, owner decision 2026-11-29) and deletes the invitation.
- Team membership `PUT` for a non-org-member by an org owner **sends an organization invitation** (state `pending`); for an existing member it **updates the role**; with team sync it errors [G3].
- Deleting a parent team deletes all child teams [G4]. Child teams inherit parent access; child members are not direct parent members [G8].
- Team sync (GHEC) and EMU external groups make membership IdP-managed [G3][G5].
- Webhooks are hints: no automatic redelivery [G6].

| # | Operation | API call | Required App permission | Read-only verification readback | Idempotency / eventual consistency | Ownership proof | Revocation readback | Class | Gate | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| H1 | Org/installation discovery | `GET /app/installations` (App JWT auth, no installation permission), `GET /installation/repositories` and `GET /orgs/{org}` (installation token) | App JWT for `/app/installations`; Metadata: read (installation token) for the other two | n/a | n/a | Admin approval of org + installation ID (GH-002) | n/a | SPS | GATE-004 | - |
| H2 | Identity link | GitHub App user OAuth, `GET /user` (numeric `id`) | user-to-server token (separate from installation token) | Store immutable numeric ID | n/a | n/a | n/a | SPS | GATE-005 | T-31 |
| H3 | Org membership prerequisite | `GET /orgs/{org}/memberships/{u}` | Members: read | `state` = `active` | n/a | Not active => `BLOCKED_EXTERNAL_PREREQUISITE` | n/a | SPS | GATE-004 | T-20 |
| H4 | Org invite / org member removal | `PUT`/`DELETE /orgs/{org}/memberships/{u}` | (Members: write) | n/a | n/a | n/a | n/a | OUT-OF-SCOPE (GH-017/018) | GATE-004 | T-20 |
| H5 | Add new direct collaborator | `PUT /repos/{o}/{r}/collaborators/{u}` `permission` | Administration: write | `201`: store invitation ID, grant `INVITED`. `204`: `collaborators?affiliation=direct` contains u with expected `role_name` | Upsert; no conditional write; `201`/`204` alone never activates | u absent in `affiliation=direct` AND no open invitation for u in `GET /repos/{o}/{r}/invitations`; permission in per-repo allowlist (GH-006) | H8 | SPS | GATE-004 | T-13, T-15, T-21, T-23 |
| H5b | PUT for existing direct collaborator or user with open invitation | same | n/a | n/a | Silently changes permission [G1] | Edge present -> no write | n/a | UNSAFE (GH-011) | GATE-004 | T-15 |
| H6 | Detect invitation acceptance | `GET /repos/{o}/{r}/invitations` (invitation gone) AND `affiliation=direct` contains u AND `.../permission` | Administration: read, Metadata: read | Both conditions; webhook `member.added` only a trigger [G6] | Invitation disappearance also on decline/expiry -> requires collaborator presence | Invitation ID bound to grant | n/a | SPS (polling logic not documented) | GATE-004 | T-13 |
| H7 | Cancel invitation (timeout/cancel) | `DELETE /repos/{o}/{r}/invitations/{id}` | Administration: write | Invitation absent; if u now direct collaborator (accept race) -> H8 rollback | Accept/cancel race possible | Broker-created invitation ID | Invitation absent and u not direct | SPS | GATE-004 | T-14 |
| H8 | Remove broker-owned direct collaborator | `DELETE /repos/{o}/{r}/collaborators/{u}` | Administration: write | `affiliation=direct` lacks u (effective access may remain via team/base) | Background updates possible [G1] | last ref; live `role_name` equals recorded | u absent from direct list | SPS | GATE-004 | T-23, T-26 |
| H9 | Read team scope | `GET /orgs/{org}/teams/{t}`, `.../repos`, `.../teams` (children), parent chain, `.../team-sync/group-mappings` (GHEC), `.../external-groups` (EMU) | Members: read | Computed scope = team repos + ancestor team repos [G8] | n/a | n/a | n/a | SPS | GATE-004 | T-17, T-19 |
| H10 | Add user to existing team | `PUT /orgs/{org}/teams/{t}/memberships/{u}` `role=member` | Members: write | `GET .../memberships/{u}` `state=active`, `role=member` | Upsert (role update); non-org-member => org invite [G3] | Membership 404; H3 active immediately before write; team not IdP-synced; approval shows full computed scope + extra-repo warning (GH-019) | H11 | SPS | GATE-004 | T-16, T-17, T-19, T-20 |
| H10b | PUT membership when member/pending, or on synced/EMU-linked team | same | n/a | n/a | Changes role / 403 [G3] | n/a | n/a | UNSAFE | GATE-004 | T-16, T-19 |
| H11 | Remove broker-owned team membership | `DELETE /orgs/{org}/teams/{t}/memberships/{u}` | Members: write | `GET .../memberships/{u}` -> 404 | 403 if synced [G3] | last ref; role unchanged | 404 | SPS | GATE-004 | T-16, T-26 |
| H12 | Change existing team repo permissions | `PUT /orgs/{org}/teams/{t}/repos/{o}/{r}` on non-broker team | n/a | n/a | Affects all members | n/a | n/a | UNSAFE (spec 4.3) | GATE-004 | T-18 |
| H13 | Create temporary team | `POST /orgs/{org}/teams` (`privacy=secret`, no parent) | Members: write | `GET /orgs/{org}/teams/{slug}` | Name collision error; whether installation-token creation adds any maintainer NOT FOUND | Slug absent before create | H16 | SPS | GATE-004 | T-22 |
| H14 | Grant repo to temporary team | `PUT /orgs/{org}/teams/{t}/repos/{o}/{r}` `permission` | Administration: write + Members: read | `GET /orgs/{org}/teams/{t}/repos/{o}/{r}` (204) + permission | Upsert | Team broker-owned; repo absent from team before write | `GET` -> 404 | SPS | GATE-004 | T-17 |
| H15 | Add member to temporary team | as H10 | Members: write | as H10 | as H10 | as H10 | as H11 | SPS | GATE-004 | T-22 |
| H16 | Delete temporary team | `DELETE /orgs/{org}/teams/{t}` | Members: write | `GET` team -> 404 | Cascades to child teams [G4] | broker-created; zero child teams; members subset of broker refs; repos subset of broker-granted; no open refs | 404 | SPS | GATE-004 | T-22 |
| H17 | Custom repository roles | `permission` = custom role name [G1] | as H5/H14 | `role_name` match | Label-to-identifier mapping not documented per edition | n/a | n/a | UNVERIFIED | GATE-004 | T-15 |
| H18 | EMU enterprise behavior | H5 direct add without invite; "repository collaborator" role [G7] | as H5 | as H5 | No invitation step | as H5 | as H8 | UNVERIFIED (edition-specific) | GATE-004 | T-13, T-19 |
| H19 | Drift detection | webhooks `member`, `membership`, `team`, `team_add` + periodic poll | Members: read | Poll is authoritative; webhooks not redelivered [G6] | n/a | n/a | n/a | SPS | GATE-004 | T-18, T-22 |

Sources (accessed 2026-11-15):
[G1] https://docs.github.com/en/rest/collaborators/collaborators
[G2] https://docs.github.com/en/rest/collaborators/invitations; https://docs.github.com/en/organizations/managing-membership-in-your-organization/inviting-users-to-join-your-organization; https://docs.github.com/en/enterprise-cloud@latest/billing/managing-the-plan-for-your-github-account/about-per-user-pricing
[G3] https://docs.github.com/en/rest/teams/members ("this endpoint will send an invitation to the person via email"; "will update the role of the team member's role")
[G4] https://docs.github.com/en/rest/teams/teams ("deleting a parent team will delete all of its child teams as well")
[G5] https://docs.github.com/en/rest/teams/team-sync; https://docs.github.com/en/rest/teams/external-groups
[G6] https://docs.github.com/en/webhooks/webhook-events-and-payloads; https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries
[G7] https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/understanding-iam-for-enterprises/abilities-and-restrictions-of-managed-user-accounts
[G8] https://docs.github.com/en/organizations/organizing-members-into-teams/about-teams ("Child teams inherit the parent's access permissions")
[G9] https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps
[G10] https://docs.github.com/en/rest/orgs/members

---

## 4. Google identity and groups via Dex (GATE-005)

| # | Operation | API call | Required permission / scope | Read-only verification | Consistency notes | Trust proof | Revocation readback | Class | Gate | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| D1 | Browser sign-in | Dex Google connector (OIDC auth code) | Google OAuth client (owner-registered) | Dex ID token signature/iss/aud/nonce/exp (workstream D) | n/a | Google `hd` identifies the Workspace domain and "You must check this claim" [O1]; it does **not** prove group membership; Google ID token has no groups claim [O1][X1] | Session expiry | SPS | GATE-005 | T-31 |
| D2 | Hosted-domain restriction | Dex `hostedDomains` | n/a | Go also checks verified email domain + allowlist | Observed locally (Dex v2.46.1, WS-D): Dex checks `hd` in its Google connector but does NOT forward `hd` into its own ID token -> Go cannot see `hd`; Go enforces its own verified-email-domain allowlist | Dex is the only `hd` checker unless proven otherwise | n/a | UNVERIFIED | GATE-005 | - |
| D3 | Group fetch in Dex | Dex `serviceAccountFilePath` + `domainToAdminEmail` (impersonated user with Groups Reader role) + domain-wide delegation of **only** `admin.directory.group.readonly`; Directory `groups.list?userKey=` [X1] | DWD configured by super admin; may take up to 24h [O4] | `groups` claim in Dex ID token | `fetchTransitiveGroupMembership` exists in source only; groups re-fetched on refresh (source reading, unconfirmed) [X2] | Lookup error -> login fails; **no admin service configured -> groups silently empty** [X2] | Group removal visible at next login/refresh | UNVERIFIED (connector status `alpha` [X3]) | GATE-005 | - |
| D4 | Authoritative admin/approver group check by LeaseGate | Directory `members.hasMember(groupKey, memberKey)` | `admin.directory.group.member.readonly` (read-only); DWD or admin role assigned to service account [O2][O4] | `isMember` | Nested only when member and group are in the same domain; cross-domain -> error [O2] | Re-check at decision time, fail closed on error | n/a | SPS | GATE-005 | T-28 |
| D5 | Transitive check alternative | Cloud Identity `groups.memberships.checkTransitiveMembership` | `cloud-identity.groups.readonly` | `hasMembership` | Only Workspace Enterprise Standard/Plus/Education or Cloud Identity Premium; others 403 [O3] | as D4 | n/a | UNVERIFIED (edition) | GATE-005 | T-28 |
| D6 | Any Google write (group membership, users) | n/a | n/a | n/a | n/a | n/a | n/a | OUT-OF-SCOPE | - | - |

Sources (accessed 2026-11-15):
[O1] https://developers.google.com/identity/openid-connect/openid-connect
[O2] https://developers.google.com/workspace/admin/directory/reference/rest/v1/members/hasMember
[O3] https://docs.cloud.google.com/identity/docs/reference/rest/v1/groups.memberships/checkTransitiveMembership
[O4] https://knowledge.workspace.google.com/admin/apps/control-api-access-with-domain-wide-delegation; https://developers.google.com/workspace/guides/create-credentials; https://developers.google.com/workspace/admin/directory/v1/guides/delegation
[X1] https://dexidp.io/docs/connectors/google/ ("Google does not support the OpenID Connect groups claim"; "If you delegate more scopes to the service account, it will not be able to access the API.")
[X2] https://github.com/dexidp/dex/blob/master/connector/google/google.go (source reading, not documentation)
[X3] https://dexidp.io/docs/connectors/ (Google row: refresh yes, groups yes, status `alpha`; alpha = "subject to change in backward incompatible ways")

---

## 5. Findings that contradict or refine the spec

| ID | Finding | Spec ref | Effect |
|---|---|---|---|
| F-1 | EKS `AssociateAccessPolicy` is an upsert: same ARN re-associate replaces scope | 4.5, 9.3.4 | Never call when ARN present, even identical scope (K6b); detect overwrite via `associatedAt` |
| F-2 | `DeleteAccessEntry` cascades to all associations | 9.3.6 | Entry delete requires zero associations at delete time |
| F-3 | `kubectl auth can-i --list` and `--as` do not reflect access policies | 9.3.7 | Functional test must use real test-principal credentials |
| F-4 | GitHub team membership PUT for non-org-member sends an org invitation | GH-017, 9.4.3 | Mandatory org-membership preflight immediately before write; residual race documented |
| F-5 | GitHub collaborator and team PUTs are upserts that silently change existing permission/role | GH-011, 4.3 | Absent-before-write mandatory; upgrade path impossible by construction |
| F-6 | Deleting a parent team deletes child teams | GH-015 | Temporary team delete requires zero child teams |
| F-7 | Same-account IAM role trust that names the user directly grants assume ability without any identity policy | 4.4, 9.2.6 | Such access is preexisting (observed); broker can only own eligibility when trust delegates to the account |
| F-8 | Dex Google connector is `alpha`; groups silently empty if no service account configured | 1.1, 17 | Go must treat missing groups as no groups; prefer LeaseGate-side `hasMember` for admin/approver checks |
| F-9 | `hasMember` nested lookup only within one domain; transitive Cloud Identity API needs premium editions | 17 | Owner must state edition and nesting needs |
| F-10 | GitHub App permissions are coarse (Administration: write, Members: write) | 9.4 privilege caveat | Endpoint allowlist in Go; Members: write could perform forbidden org invites |
