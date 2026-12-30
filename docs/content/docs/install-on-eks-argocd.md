---
title: Install on EKS with ArgoCD
weight: 10
---

A reference deployment: one LeaseGate in namespace `leasegate` on an EKS cluster, deployed by ArgoCD from the OCI Helm
chart (`oci://ghcr.io/arush-sal/charts/leasegate`), managing EKS clusters in one or more regions of an AWS account and a
GitHub organization. Read [Install on Kubernetes]({{< relref "install-on-kubernetes.md" >}}) first for the chart basics.
Working example files live in `deploy/examples/eks-argocd/` (Application, values, NetworkPolicy egress).

## Migrations under ArgoCD

The default Helm hook migrate Job (`migrate.mode: helmHook`) does not fit ArgoCD: ArgoCD runs `helm template`, so
hooks become sync hooks, and PreSync hooks run before **all** sync waves. If your Secrets come from External Secrets
Operator (ExternalSecret resources in the same Application), the PreSync Job would start before the ExternalSecrets exist
and fail on missing Secrets.

Use `migrate.mode: argocdWave` instead. Ordering by sync wave:

| Wave | Resources |
| --- | --- |
| `"0"` | Your ExternalSecrets (and the chart's ServiceAccounts and ConfigMaps) |
| `"1"` | migrate Job (normal resource, not a hook) |
| `"2"` | api, worker, web Deployments |

The Job is immutable, so its name carries a short hash of the whole rendered Job spec (image, environment, resources and
every other pod-template input) plus the scopes values (`<fullname>-migrate-<hash>`); any effective change creates a new Job and ArgoCD prunes the old one. There is deliberately no
`ttlSecondsAfterFinished` in this mode: TTL deletion would show as OutOfSync and `selfHeal` would re-create the Job in a loop.

ExternalSecrets must be at sync-wave `"0"` or lower. Be aware that a wave-0 ExternalSecret can report Healthy before its
Secret exists, so the migrate Job pod may start and sit in `CreateContainerConfigError`. `migrate.activeDeadlineSeconds`
(default 900, both modes) is the backstop: the Job fails after the deadline and the sync errors instead of hanging.

Alternative when the Secrets already exist before the sync (not created in the same Application): keep
`migrate.mode: helmHook` and set `migrate.argocdHookAnnotations: true`, which adds `argocd.argoproj.io/hook: PreSync` and a
hook-delete-policy.

## AWS credentials: IRSA on the worker only

Only the worker calls AWS and GitHub. Annotate **only the worker ServiceAccount** with the role ARN:

```yaml
serviceAccount:
  worker:
    annotations:
      eks.amazonaws.com/role-arn: arn:aws:iam::<ACCOUNT_ID>:role/leasegate-worker
```

Each component has its own ServiceAccount (`serviceAccount.api`, `serviceAccount.worker`, `serviceAccount.web`,
`serviceAccount.migrate`, each with `name` and `annotations`). Rendering fails if `eks.amazonaws.com/role-arn` is set on
any ServiceAccount other than the worker's.

The chart sets `automountServiceAccountToken: false`, but the EKS pod-identity webhook injects the projected
web-identity token into any pod whose ServiceAccount carries the annotation, regardless of that setting. So an annotation
on the api, web or migrate ServiceAccount would hand those pods AWS credentials. The chart uses a separate ServiceAccount
per component and refuses to render if `eks.amazonaws.com/role-arn` appears on any ServiceAccount other than the worker's.

Enable the real providers per component under `providers.*` (`providers.mode`, `providers.aws.{enabled,accountId,region}`,
`providers.eks.{enabled,accountId,regions}`, `providers.github.{enabled,appId,privateKey}`; `githubLink.*` for the
GitHub identity-link login flow). `providers.mode` defaults to `none` and is always rendered explicitly; the chart refuses
`mock` or `fake` while a real provider is enabled unless `providers.allowMockWithReal: true` (staging/dev only). The
non-secret settings (enabled flags, account ids, regions, GitHub App id) render on both the api and the worker so the api
can list the enabled providers; the GitHub App key and AWS credentials stay on the worker only.

## Two database roles

Run migrations as a schema-owning role and the running services as a DML-only role, so a compromised API or worker
cannot drop tables or disable the append-only audit triggers.

| Setting | Meaning |
| --- | --- |
| `database.existingSecret` / `database.urlKey` | Connection URL for api, worker and doctor: the **app** role |
| `database.migrate.existingSecret` / `database.migrate.urlKey` | Connection URL for the migrate Job: the **owner** role (default: the app secret) |
| `database.appRole` | Role name that `leasegate migrate` grants least privilege to (empty = single-role mode, no grants) |
| `database.allowOwnerRole` | Let `doctor` pass in production when the app role owns tables (default `false`) |

After the schema migrations `leasegate migrate` idempotently grants `database.appRole`: USAGE on the schema,
SELECT/INSERT/UPDATE/DELETE on mutable tables, SELECT and INSERT only on append-only tables (the audit chain), sequence
usage, and default privileges for future tables. In `production` `leasegate doctor` fails if the connected role owns any
LeaseGate table.

Create the two roles once, as a superuser (CloudNativePG: `postgres`; RDS: the master user):

```sql
CREATE ROLE leasegate_owner LOGIN PASSWORD '<owner-password>';
CREATE ROLE leasegate_app   LOGIN PASSWORD '<app-password>';
-- RDS (PostgreSQL 16+): the master user must be able to SET ROLE to the owner to create its database.
GRANT leasegate_owner TO CURRENT_USER;
CREATE DATABASE leasegate OWNER leasegate_owner;
-- PostgreSQL 15+: the public schema belongs to pg_database_owner, so only the owner can create tables.
-- PostgreSQL 14 or older, connected to leasegate:
--   ALTER SCHEMA public OWNER TO leasegate_owner; REVOKE CREATE ON SCHEMA public FROM PUBLIC;
-- Never make leasegate_app a superuser, rds_superuser or a member of leasegate_owner.
```

On CloudNativePG you can declare the same thing: `bootstrap.initdb: {database: leasegate, owner: leasegate_owner,
secret: {name: leasegate-owner}}` plus `managed.roles: [{name: leasegate_app, ensure: present, login: true,
passwordSecret: {name: leasegate-app}}]`.

Then point `database.migrate.existingSecret` at the owner URL, `database.existingSecret` at the `leasegate_app` URL and
set `database.appRole: leasegate_app`. `leasegate migrate` refuses an app role that is a superuser, owns tables or is a
member of the owner role.

## Declarative scopes

Provider scopes (which cluster, with which allowlist and protect tag) can be declared in values instead of registered by
hand through the admin API:

```yaml
scopes: []   # see deploy/examples/eks-argocd/ for a full example
```

Each entry (unknown fields are rejected):

```yaml
scopes:
  - provider: aws                      # aws | eks | github
    scope_key: "111122223333"          # aws: 12-digit account id
    protect_tag_key: example-protect   # pick a tag your IaC does not put on parent resources
    protect_tag_value: "true"
  - provider: eks
    scope_key: aws/111122223333/eks/<region>/example-cluster
    protect_tag_key: example-protect
    protect_tag_value: "true"
    eks:
      allowed_policy_arns: [arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy]
      allowed_namespaces: [dev]
      allow_cluster_scope: false
      cluster_scope_policy_arns: [arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy]
  - provider: github
    scope_key: github/<numeric-org-id>
    installation_id: "<app-installation-id>"
    protect_tag_key: example-protect
    protect_tag_value: "true"
    github:
      allowed_permissions: [read, write]
```

For EKS, `allow_cluster_scope: true` lets every allowed policy be granted cluster-wide. To limit cluster scope to some
of them, list those in `cluster_scope_policy_arns` (a subset of `allowed_policy_arns`) and leave `allow_cluster_scope`
false or unset; setting both is rejected.

Optional per entry: `allowed_catalogs` and `protected_by_design: true` (see below). The full field reference is the
package documentation of `internal/scopes`.

The list is rendered into a ConfigMap and `leasegate migrate` upserts each scope exactly as the admin "register scope"
API would (same validation, audited with the file's sha256). Scopes not in the file are left alone (nothing is deleted);
unchanged scopes cause no write and no audit event.

**Pick a protect tag your IaC does not put on parent resources.** The guard re-reads the cluster's tags before every EKS
write and denies the grant when the cluster carries the scope's protect tag. If your IaC applies a tag to every resource
(for example provider-level default tags) and you choose that tag as the protect tag, every grant in that scope is denied.
Use a dedicated key such as `leasegate:protect` and tag only what must stay untouchable. LeaseGate detects the mistake:
the worker logs a warning and sets the `leasegate_scope_parent_protected` gauge, and the grant preflight denial names the
parent resource. `leasegate doctor` warns, and **fails** (in production) only when such a scope also has requestable
catalog entries, which is the real misconfiguration.

Tagging a whole cluster or account with the protect tag is a valid way to make it fully off-limits. Mark that scope
`protected_by_design: true` in the scopes file (or admin API) to silence the warning and keep the gauge at 0; doctor
still fails if the scope has requestable catalog entries. See [IaC coexistence](#iac-coexistence) below.

## Approver groups (policy data)

The policy bundle names no approver group; without one every request is denied (`no approver group configured`) and
`leasegate doctor` (the api init container) fails in production and staging. Set `policy.data` and list the same groups
in `auth.approverGroups`:

```yaml
auth:
  approverGroups: [platform-leads@example.com, k8s-leads@example.com]
policy:
  data:
    approver_groups: ["group:platform-leads@example.com"]
    approver_groups_by_scope:
      aws/111122223333/eks/<region>/prod-cluster: ["group:k8s-leads@example.com"]
```

The chart renders it into the ConfigMap `<release>-policy-data`, mounts it read-only on api and worker and sets
`LEASEGATE_POLICY_DATA_FILE`; a change rolls both Deployments (`checksum/policy-data`). Precedence, validation and the
effective policy digest are described in [Policy](../policy/#policy-data-who-may-approve).

### Bootstrap: select the root resource (required for IAM and EKS edges)

Discovery never marks anything eligible by itself. Every IAM edge has the AWS account resource (`aws/<account>`) among
its parents, and every EKS edge has the cluster resource, so until an admin selects that root `MANAGEABLE`, requests fail
with `OWNERSHIP_UNKNOWN` (the denial detail reads like `parent aws/111122223333 has no MANAGEABLE selection`). Do one of:

- In the admin UI (or `POST /api/v1/admin/resources/{id}/selection`), select the account resource (and each cluster)
  `MANAGEABLE` after reviewing its evidence, once the first discovery run has recorded it.
- Or declare it in the scopes file with `root_selection`:

  ```yaml
  scopes:
    - provider: aws
      scope_key: "111122223333"
      protect_tag_key: example-protect
      protect_tag_value: "true"
      root_selection: manageable       # manageable | excluded; omitted leaves the current selection alone
    - provider: eks
      scope_key: aws/111122223333/eks/<region>/example-cluster
      root_selection: manageable       # selects the cluster resource
      # protect tag and eks allowlist as above
  ```

  `leasegate migrate` applies it exactly as the admin selection would (audited as `resource.selected`, actor system,
  origin config, carrying the file's sha256; idempotent, no write when unchanged). The root must have been discovered
  first: on a brand-new install the first sync reports `root_selection pending` and a later sync (after the worker's first
  discovery) applies it. The account is only one of an IAM edge's parents: the user or role and the policy it names
  must also be discovered and selected `MANAGEABLE` (an EKS edge likewise needs its IAM principal), and the denial
  detail names whichever parent is still missing.

  Config may tighten, never loosen. `excluded` is applied even over an admin `MANAGEABLE` (the audit reason says it
  overrode an admin selection). `manageable` is applied only when the root has no selection or its current selection
  came from config; it never overrides an admin `EXCLUDED`. In that case the admin's choice is kept, `migrate` logs a
  WARN, one `resource.selection_conflict` audit event is written per distinct file sha256 (repeated syncs with the same
  file add nothing), and `leasegate doctor` WARNs listing the conflicting roots. To hand a root back to config, an admin
  sets it to the config's value (there is no clear endpoint). The only stuck case is admin `EXCLUDED` against config
  `manageable`, which a human resolves deliberately (the admin selects `MANAGEABLE`, or the file drops or changes the
  entry).

A resource carrying the scope's protect tag stays protected whatever is selected.

## OIDC: Dex or direct Google

Both are first-class. `oidc.mode: dex` (env `LEASEGATE_OIDC_MODE=dex`) is the default. For direct Google sign-in, set
`oidc.mode: google` (`LEASEGATE_OIDC_MODE=google`). The existing `dex.issuer`, `dex.clientId` and `dex.clientSecret`
values remain the OIDC client configuration in both modes; in google mode the issuer must be `https://accounts.google.com`
or configuration validation fails.

Rules in google mode:

- The identity key is issuer plus Google's immutable `sub`; `email_verified` must be true.
- The hosted-domain (`hd`) check is optional: `oidc.requireHostedDomain` (env `LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN`),
  default true in google mode and false otherwise. When enabled: a token with `hd` must have it in `auth.allowedDomains`;
  a token without `hd` (consumer account, external user or contractor) is admitted only if its email is listed exactly in
  `auth.allowedUsers` (case-insensitive); an allowed email domain without a matching `hd` is rejected (no email-suffix
  trust). Consequence: an allowlisted external user whose own Google Workspace sends an `hd` claim for their own domain is
  rejected (fail closed). Either add that domain to `auth.allowedDomains` (this admits the whole domain, subject to the
  user and group rules) or set `oidc.requireHostedDomain=false`. When disabled, the normal domain and email checks apply (`email_verified` is still required).
- `AllowedConnectors` must be empty (Dex connectors do not exist here).
- Groups still come from the Google Directory API. If no rule uses groups at all (`auth.*Groups` empty and no `group:`
  approver in `policy.data`), set `directory.mode: none`: no service account or domain-wide delegation is needed, also in
  production. Configuration validation refuses `none` together with any `auth.*Groups`, and `leasegate doctor` fails
  when `policy.data` names a group.
- Domain-wide requesters plus exact external users: list your own domains in `auth.requesterDomains` (a subset of
  `auth.allowedDomains`). Any account whose signed `hd` is in that list logs in as requester, in addition to
  `auth.allowedUsers` / `auth.allowedGroups`. Other domains in `auth.allowedDomains` (for example a contractor's own
  Workspace) admit only their exact `allowedUsers` entries. `requesterDomains` is never matched on the email suffix and
  requires `oidc.requireHostedDomain: true`. Example:

  ```yaml
  oidc: {mode: google, requireHostedDomain: true}
  directory: {mode: none}
  auth:
    allowedDomains: [example.com, contractor.example]
    requesterDomains: [example.com]
    allowedUsers: [alice@contractor.example]
    adminUsers: [admin@example.com]
    approverUsers: [lead@example.com]
  policy:
    data:
      approver_groups: ["user:lead@example.com"]
  ```

Google Cloud console:

1. APIs & Services -> OAuth consent screen: Internal (Workspace users only) or External (if external users with
   other Google accounts must log in). Scopes `openid`, `email`, `profile`.
2. Credentials -> Create credentials -> OAuth client ID, type "Web application".
3. Authorized redirect URI: `<publicUrl>/auth/callback` (exact https match). No JavaScript origins are needed: the
   code exchange happens server-side with PKCE.
4. Store the client secret in a Kubernetes Secret and reference it from `dex.clientSecret` (the chart's OIDC client
   settings are used in both modes); set `dex.issuer: https://accounts.google.com`, `dex.clientId` and `dex.redirectUrl: <publicUrl>/auth/callback`.

Equivalent environment: `LEASEGATE_OIDC_MODE=google`, `LEASEGATE_OIDC_ISSUER=https://accounts.google.com`,
`LEASEGATE_OIDC_REDIRECT_URL=<publicUrl>/auth/callback`, `LEASEGATE_AUTH_ALLOWED_DOMAINS` (Workspace `hd` values),
`LEASEGATE_AUTH_ALLOWED_USERS` (exact emails; external users without `hd` go here). Leave
`LEASEGATE_AUTH_ALLOWED_CONNECTORS` unset.

## Slack

Slack is optional and can stay disabled. Slack commands and interactivity use Slack's HTTP endpoints
(`/api/v1/integrations/slack/commands` and `/api/v1/integrations/slack/interactions`), so Slack must be able to reach a
public HTTPS URL for LeaseGate. Socket Mode is not supported yet; it is planned before Slack intake is recommended for
clusters that are not internet-facing.

## NetworkPolicy egress

The chart ships a default-deny NetworkPolicy plus the `networkPolicy.egress` passthrough. Kubernetes NetworkPolicy has
**no FQDN support**: it matches pod, namespace and CIDR selectors only. You therefore have three options:

1. CIDR egress on port 443 (broad: cloud endpoints change addresses; AWS and Google publish ranges but they are large).
2. An egress proxy or gateway, allowing only the proxy.
3. A CNI with FQDN policies (Cilium `toFQDNs`, Calico DNS policy) in addition to or instead of the plain policy.

Endpoints the pods need, by component:

| Who | Destination | Why |
| --- | --- | --- |
| api, worker, migrate, doctor | PostgreSQL (CloudNativePG service, or RDS endpoint) on 5432 | Database |
| api | `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` | OIDC login (google mode) |
| api, worker | `admin.googleapis.com` | Directory API group lookup |
| worker | `iam.amazonaws.com` (IAM is global) | IAM provider |
| worker | `sts.<region>.amazonaws.com` (STS regional endpoint, one per region you use) | Credential exchange and identity checks |
| worker | `eks.<region>.amazonaws.com` (one per region you manage) | EKS access entries |
| worker, api | `api.github.com` | GitHub provider and identity link |
| both | cluster DNS (UDP and TCP 53) | Name resolution |

Use the regions you actually manage. A ready example is `deploy/examples/eks-argocd/`.

## Prometheus scraping without the operator

The api and worker expose a named container port `metrics`. With a plain Prometheus using annotation discovery, set
`metrics.prometheusAnnotations.enabled: true` to add `prometheus.io/scrape`, `prometheus.io/port` and `prometheus.io/path`
to the pods. With the NetworkPolicy on, allow your Prometheus pods through `networkPolicy.metricsFrom`. For alerts without
the operator, load the plain rules file `deploy/prometheus/rules.yaml` into Prometheus (`rule_files`); `PodMonitor` and
`PrometheusRule` stay optional (`metrics.podMonitor.enabled`, `metrics.prometheusRule.enabled`).

## IaC coexistence

LeaseGate coexists with infrastructure-as-code (Terraform, OpenTofu, CloudFormation, Pulumi) that manages the same
account. The model is described in
[Ownership evidence](https://github.com/arush-sal/leasegate/blob/master/docs/terraform-ownership.md); this is the checklist.

- **Tag namespace.** LeaseGate tags use the stable prefix `leasegate:` (`leasegate:owner`, `leasegate:operation-id`) and are
  put only on objects LeaseGate creates: its broker policies and the EKS access entries it creates. It never tags IAM users
  or roles. Terraform: set `ignore_tags { key_prefixes = ["leasegate:"] }` on the AWS provider. Pulumi: use `ignoreChanges`
  on `tags` or a tag transformation that preserves `leasegate:` keys. CloudFormation: tag drift appears in drift detection;
  do not manage these objects in a stack.
- **Exclusive or authoritative resources.** Anything that owns a complete set reverts out-of-band changes, including
  LeaseGate grants. Terraform: `aws_iam_user_policy_attachments_exclusive`, `aws_iam_policy_attachment` and
  `aws_iam_group_membership` strip LeaseGate grants unless `lifecycle { ignore_changes = [users] }` (the
  `aws_iam_group_membership` plus `ignore_changes = [users]` pattern is the safe form). Pulumi: the same resources need
  `ignoreChanges`. CloudFormation: stack updates and drift remediation can revert out-of-band membership or attachments, so
  do not manage the same group membership or policy attachments in the stack.
- **EKS access entries.** LeaseGate never writes an entry your IaC created unless an admin selected it `MANAGEABLE` and it
  carries no protect tag. If the principal already has the same-scope association the request ends `ALREADY_HAS_ACCESS`
  with no write; a different scope is a conflict.
- **Protect tag.** Not one your IaC puts on parent resources (see Declarative scopes).

### Moving an edge from IaC to LeaseGate

For each edge you want LeaseGate to own: remove it from IaC and apply, then grant it through LeaseGate. The order matters
because of how each edge type fails otherwise:

| Edge type | Why remove from IaC first |
| --- | --- |
| EKS access entry / association | If LeaseGate creates the entry while IaC still declares it, the IaC's next apply fails (`ResourceInUse` / already exists), or if IaC owns the entry LeaseGate refuses to write it. |
| IAM group membership | An authoritative membership resource reverts to its declared members on the next apply and silently removes the LeaseGate-added user (or removes the user you just granted). |
| IAM user managed-policy attachment | An exclusive attachment resource detaches anything not declared, so a LeaseGate grant is removed at the next apply, and re-adding it in IaC would later conflict with expiry. |

## Verifying

`make test-kind` covers the chart steps; this reference deployment itself has not been validated against a live
account by the maintainers yet (real-sandbox gates pending).
