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

The Job is immutable, so its name carries a short hash of the image digests and the migrate, database and scopes values
(`<fullname>-migrate-<hash>`); a change creates a new Job and ArgoCD prunes the old one. There is deliberately no
`ttlSecondsAfterFinished` in this mode: TTL deletion would show as OutOfSync and `selfHeal` would re-create the Job in a loop.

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

<!-- TODO(phase-a): confirm exact values keys for per-component ServiceAccount annotations in the final chart -->

The chart sets `automountServiceAccountToken: false`, but the EKS pod-identity webhook injects the projected
web-identity token into any pod whose ServiceAccount carries the annotation, regardless of that setting. So an annotation
on the api, web or migrate ServiceAccount would hand those pods AWS credentials. The chart uses a separate ServiceAccount
per component and refuses to render if `eks.amazonaws.com/role-arn` appears on any ServiceAccount other than the worker's.

Enable the real providers per component under `providers.*` (`providers.mode`, `providers.aws.{enabled,accountId,region}`,
`providers.eks.{enabled,accountId,regions}`, `providers.github.{enabled,appId,privateKey}`; `githubLink.*` for the
GitHub identity-link login flow).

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

<!-- TODO(phase-a): paste the SQL to create the owner and app roles (CloudNativePG managed roles / RDS) once the dbroles workstream finalises it -->

## Declarative scopes

Provider scopes (which cluster, with which allowlist and protect tag) can be declared in values instead of registered by
hand through the admin API:

```yaml
scopes: []   # see deploy/examples/eks-argocd/ for a full example
```

<!-- TODO(phase-a): document the final scope entry schema (fields, example for an EKS cluster) from the a-scopes workstream -->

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
  trust). When disabled, the normal domain and email checks apply (`email_verified` is still required).
- `AllowedConnectors` must be empty (Dex connectors do not exist here).
- Groups still come from the Google Directory API.

<!-- TODO(phase-a): Google Cloud console steps (OAuth consent screen, client type, authorized redirect URI) and the exact callback path -->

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
