---
title: Install on EKS with ArgoCD
weight: 10
---

A reference deployment: one LeaseGate in namespace `leasegate` on an EKS cluster, deployed by ArgoCD from the OCI Helm
chart (`oci://ghcr.io/arush-sal/charts/leasegate`), managing EKS clusters in several regions of one AWS account and one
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

**Use a dedicated protect tag, not `Managed-By`.** The guard re-reads cluster tags before every EKS write and denies the
grant when the cluster carries the scope's protect tag. If Terraform `default_tags` puts `Managed-By=terraform` on every
cluster, using that as the protect tag would deny every EKS grant. A scope whose protect tag key is `Managed-By`
(case-insensitive) is rejected unless the scope sets `allow_terraform_tag_as_protect: true`. Choose a key such as
`leasegate:protect` that Terraform does not apply globally, and tag only what must stay untouchable. See
[Terraform coexistence](#terraform-coexistence) below.

## Google OIDC (no Dex)

Set `oidc.mode: google` (env `LEASEGATE_OIDC_MODE=google`; default `dex`). The existing `dex.issuer`, `dex.clientId` and
`dex.clientSecret` values remain the OIDC client configuration; in google mode the issuer must be
`https://accounts.google.com` or configuration validation fails.

Rules in google mode:

- The identity key is issuer plus Google's immutable `sub`; `email_verified` must be true.
- A token with an `hd` (Workspace domain) claim must have `hd` in `auth.allowedDomains`.
- A token without `hd` (consumer or vendor account) is admitted only if its email is listed exactly in `auth.allowedUsers`
  (case-insensitive).
- A token whose email domain is allowed but whose `hd` does not match is rejected: there is no email-suffix trust.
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
| worker | `sts.us-east-1.amazonaws.com`, `sts.ap-southeast-2.amazonaws.com` (STS regional endpoints, one per region you use) | Credential exchange and identity checks |
| worker | `eks.us-east-1.amazonaws.com`, `eks.ap-southeast-2.amazonaws.com` | EKS access entries |
| worker, api | `api.github.com` | GitHub provider and identity link |
| both | cluster DNS (UDP and TCP 53) | Name resolution |

Adjust the regions to those you manage. A ready example is `deploy/examples/eks-argocd/`.

## Prometheus scraping without the operator

The api and worker expose a named container port `metrics`. With a plain Prometheus using annotation discovery, set
`metrics.prometheusAnnotations.enabled: true` to add `prometheus.io/scrape`, `prometheus.io/port` and `prometheus.io/path`
to the pods. With the NetworkPolicy on, allow your Prometheus pods through `networkPolicy.metricsFrom`. For alerts without
the operator, load the plain rules file `deploy/prometheus/rules.yaml` into Prometheus (`rule_files`); `PodMonitor` and
`PrometheusRule` stay optional (`metrics.podMonitor.enabled`, `metrics.prometheusRule.enabled`).

## Terraform coexistence

LeaseGate coexists with Terraform that manages the same AWS account. The model is described in
[Ownership evidence](https://github.com/arush-sal/leasegate/blob/master/docs/terraform-ownership.md); this section
is the practical checklist.

- **Tag namespace.** LeaseGate tags use the stable prefix `leasegate:` (`leasegate:owner`, `leasegate:operation-id`) and
  are put only on objects LeaseGate creates: its broker policies and the EKS access entries it creates. It never tags IAM
  users or roles. Configure the AWS provider with `ignore_tags { key_prefixes = ["leasegate:"] }` so Terraform does not
  try to remove them.
- **Exclusive resources.** Resources that own a complete set remove anything else on the next apply, including LeaseGate
  grants: `aws_iam_user_policy_attachments_exclusive`, `aws_iam_policy_attachment`, `aws_iam_group_membership`. Either do not
  use them for principals LeaseGate grants to, or add `lifecycle { ignore_changes = [users] }`. The
  `aws_iam_group_membership` with `ignore_changes = [users]` is the safe form.
- **EKS access entries.** LeaseGate never writes an access entry created by Terraform unless an admin selected it
  `MANAGEABLE` and it carries no protect tag. If the principal already has the same-scope association the request ends
  `ALREADY_HAS_ACCESS` with no write; a different scope is a conflict.
- **Migrating vendor access from Terraform to LeaseGate.** Destroy the Terraform-managed access entries first, then grant
  through LeaseGate. Otherwise LeaseGate's entry exists and Terraform's next apply fails with `ResourceInUse`.
- **Protect tag.** It must not be a tag Terraform puts on clusters via `default_tags` (see Declarative scopes).

## Verifying

`make test-kind` covers the chart steps; this reference deployment itself has not been validated against a live
account by the maintainers yet (real-sandbox gates pending).
