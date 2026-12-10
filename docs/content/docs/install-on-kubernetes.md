---
title: Install on Kubernetes
weight: 9
---

The Helm chart lives in `deploy/helm/leasegate`. `make test-kind` runs every step on this page on a throwaway kind
cluster; follow the same steps for a real cluster, replacing the test-only pieces (marked TEST ONLY). Deploying with ArgoCD on EKS? See
[Install on EKS with ArgoCD]({{< relref "install-on-eks-argocd.md" >}}).

## What the chart needs

| Dependency | How the chart takes it |
| --- | --- |
| PostgreSQL 18 | `database.existingSecret` (key `url`, a `postgres://` URL) |
| Dex (OIDC) | `dex.issuer`, `dex.redirectUrl`, `dex.clientSecret.existingSecret` (key `client-secret`) |
| Denial-audit pseudonym key | `session.auditPseudonymKey.existingSecret` (key `audit-pseudonym-key`, >= 32 bytes) |
| Group directory | `directory.mode: google` + `directory.serviceAccount.existingSecret`; `static` + ConfigMap only with `env: staging` |
| Private CA (optional) | `trustedCA.existingSecret` (key `ca.crt`), added to the pods' trust via `SSL_CERT_DIR` |
| Ingress with TLS | `ingress.className`, `ingress.host`, `ingress.tls.secretName` |

Values never hold secrets: every secret is an `existingSecret` reference.

What the chart does:

- **Migrations:** a `pre-install,pre-upgrade` hook Job, so pods never serve on an old schema.
- **Preflight:** the api pods run `leasegate doctor` as an init container. It is read-only and needs the database, the
  OIDC discovery document and the directory file.
- **Pod security:** non-root (65532), read-only root filesystem, all capabilities dropped, seccomp `RuntimeDefault`.
- **Availability:** resource requests and limits, probes on `/health/live` and `/health/ready`, and an api
  PodDisruptionBudget whenever `api.replicas > 1`.
- **Graceful termination:** api and worker containers get a native `preStop` sleep (`shutdown.preStopSleepSeconds`,
  default 10) so endpoints and the ingress drop a terminating pod while it still serves; SIGTERM then drains HTTP for
  up to `shutdown.timeoutSeconds` (default 10, `LEASEGATE_SHUTDOWN_TIMEOUT`). `terminationGracePeriodSeconds` is
  their sum plus 5. The sleep action needs Kubernetes >= 1.30 (the chart's `kubeVersion`).
- **Monitoring (opt-in):** `metrics.podMonitor.enabled` and `metrics.prometheusRule.enabled`. These need the Prometheus
  Operator CRDs. With the NetworkPolicy on, the PodMonitor also requires `networkPolicy.metricsFrom` (the Prometheus
  pods or namespace), which opens port 9090 to that source only; the chart refuses to render without it. The alerts are revocation overdue (critical), grants at risk before the deadline, OPA decision
  errors, outbox backlog, notification failures, unacknowledged dead letters, open drift and approved scopes the
  drift scan could not inspect (`leasegate_reconcile_scopes_skipped`). The plain rule file is
  `deploy/prometheus/rules.yaml` (the chart carries a byte-identical copy); `make test-alerts` runs `promtool check
  rules` and the `promtool test rules` unit tests in `deploy/prometheus/rules_test.yaml`.
- **NetworkPolicy:** a default-deny policy plus the `networkPolicy.ingressFrom` and `networkPolicy.egress` you add. It
  is only enforced when the CNI implements NetworkPolicy. Do not treat it as a control on a CNI that ignores it.
  `TEST_KIND_CNI=calico make test-kind` proves enforcement on kind with Calico (see Verification status).

## Steps (exactly what `make test-kind` runs)

```sh
# 1. Ingress and certificates (versions pinned in scripts/test-kind.sh)
helm install traefik oci://ghcr.io/traefik/helm/traefik --version 43.0.0 -n traefik --create-namespace --wait
helm install cert-manager oci://quay.io/jetstack/charts/cert-manager --version v1.21.3 -n cert-manager \
  --create-namespace --set crds.enabled=true --wait
kubectl create namespace leasegate
kubectl apply -f tests/kind/pki.yaml   # TEST ONLY: self-signed CA ClusterIssuer + leasegate-tls certificate

# 2. PostgreSQL and Dex (TEST ONLY manifests; use your managed database and Dex with the Google connector in production,
#    see deploy/examples/dex/google-connector.yaml)
kubectl apply -f tests/kind/postgres.yaml -f tests/kind/dex.yaml

# 3. Secrets and directory, by reference
kubectl -n leasegate create secret generic leasegate-db --from-literal=url='postgres://leasegate:...@postgres.leasegate.svc:5432/leasegate?sslmode=disable'
kubectl -n leasegate create secret generic leasegate-dex --from-literal=client-secret='<dex client secret>'
kubectl -n leasegate create secret generic leasegate-audit --from-literal=audit-pseudonym-key="$(openssl rand -hex 32)"
kubectl -n leasegate create configmap leasegate-groups --from-file=groups.json=tests/fixtures/dev/groups.json  # staging only

# 4. Install, seed (TEST ONLY fixture data), upgrade
helm install leasegate deploy/helm/leasegate -n leasegate -f deploy/helm/leasegate/ci/kind-values.yaml \
  --set image.repository=<repo> --set image.tag=<tag> --wait
kubectl -n leasegate exec -i deploy/postgres -- psql -U leasegate -d leasegate < tests/fixtures/dev/seed.sql
helm upgrade leasegate deploy/helm/leasegate -n leasegate -f deploy/helm/leasegate/ci/kind-values.yaml \
  --set image.repository=<repo> --set image.tag=<tag> --wait
```

### Verification status

Verified on 2026-11-29 by `make test-kind` (exit 0, v0.1.0-rc.1 release prep; kind node v1.36.1, Traefik chart 43.0.0,
cert-manager v1.21.3), which runs these exact steps:

| Step | Verified on kind | Notes |
| --- | --- | --- |
| 1. Traefik, cert-manager, CA issuer + certificate | yes | `tests/kind/pki.yaml` is TEST ONLY |
| 2. PostgreSQL and Dex | yes (test manifests) | managed PostgreSQL and Dex with Google: not verified |
| 3. Secrets and directory ConfigMap by reference | yes | `directory.mode: google` + service account: not verified |
| 4. `helm install` (migrate pre-install hook, doctor init container) | yes | |
| 4. seed + `helm upgrade` (pre-upgrade hook; history superseded,deployed) | yes | |
| HSTS through the ingress, Dex discovery through the CA | yes | |
| Browser login/approve/revoke over https (13 Playwright specs) | yes | `__Host-` cookie Secure, HttpOnly, Path=/ |
| `env: production`, public certificate, real issuer, `providers.mode: none` | no | config refuses mock in production |
| PodMonitor / PrometheusRule objects | templated only | no Prometheus Operator CRDs on kind; rules pass `make test-alerts` |
| NetworkPolicy enforcement | yes, with `TEST_KIND_CNI=calico` (Calico v3.33.1, manifest sha256-pinned, images by digest) | a fresh pod in `default` or in `leasegate` (not in `ingressFrom`) cannot reach `leasegate-api:8080`; the same probe from the `traefik` namespace can, and the browser suite passes through the ingress. Default kindnet runs do not assert enforcement |
| Rolling upgrade without 5xx | yes | the post-upgrade HSTS check through the ingress runs once, without retries, right after `helm upgrade --wait` (preStop sleep) |
| Backup/restore | separately, by `make test-backup` (containers, not kind) | `pg_dump` restore, and PITR: WAL archive + `pg_basebackup` + `recovery_target_time` |

The production differences are:

- `env: production` (the default).
- `directory.mode: google`.
- A real issuer and a public certificate.
- No mock provider. The config refuses it in production; see ADR-0021 for `staging`.

## kind specifics

The public names must resolve the same way for the browser and for the pods, because the OIDC issuer URL has to match
exactly. `make test-kind` handles this as follows:

- **Traefik:** served on NodePort 30443, which kind maps to a random `127.0.0.1` port.
- **Browser:** Playwright starts Chromium with `--host-resolver-rules="MAP leasegate.test:443 127.0.0.1:<port>, MAP
  dex.leasegate.test:443 127.0.0.1:<port>"`. The test CA is added to an NSS db under a private `HOME`, so TLS is
  verified, not ignored, and the `__Host-` Secure cookie is really set.
- **Pods:** CoreDNS rewrites `leasegate.test` and `dex.leasegate.test` to `traefik.traefik.svc.cluster.local`, and the
  pods trust the CA through `trustedCA`.
- **Image:** built locally from `deploy/docker/Dockerfile.embedded`, loaded with `kind load docker-image`, and run with
  `pullPolicy: Never`. It is referenced by tag because a locally built image has no registry digest. Production pins
  `image.embedded.digest`.
- **CNI:** kindnet by default. `TEST_KIND_CNI=calico` creates the cluster without the default CNI
  (`podSubnet: 192.168.0.0/16`), installs Calico from its checksum-verified manifest with images rewritten to digests,
  and after the upgrade runs a busybox `wget` probe of the api Service from the `traefik`, `default` and `leasegate`
  namespaces, expecting `traefik=Succeeded default=Failed leasegate=Failed`.
- **Debugging:** set `KEEP_CLUSTER=1` to keep the cluster after the run.
