# Checkpoint 3 report: Helm on kind, ops and release proof

Date: 2026-11-16. Branch: `cp3`, base `master` (`f048a5c`, CP1 merge). Not merged.

## Recommendation

**GO for owner testing.** `make test-kind` installs the chart prod-like on a throwaway kind cluster and passes the
browser E2E (13 Playwright specs) over https with real `__Host-` Secure cookies. Codex said NO-GO with 2 HIGH and
2 MEDIUM findings. All four are fixed with tests. After the fixes, every required target exits 0.

## What was built

| Area | Change | Commit |
|---|---|---|
| Config | `staging` env (mock provider and static directory allowed); HSTS outside dev; production still refuses mock/static/insecure cookies | `85bc699` |
| Chart | non-root, read-only rootfs, drop ALL, seccomp, resources, probes, api PDB, `existingSecret` everywhere, `doctor` init container, opt-in PodMonitor + PrometheusRule, staging and kind values, chart-test assertions | `52f494e` |
| kind | `make test-kind`: unique `leasegate-e2e-<id>` cluster, Traefik, cert-manager self-signed CA (trusted in Chromium, not bypassed), in-cluster Postgres + Dex, `helm install` (pre-install migrate hook), seed, `helm upgrade` (pre-upgrade hook), Playwright over https; cluster deleted on exit | `12ceaab` |
| CLI | `leasegate reconcile --read-only`; outbox/notification gauges | `56e5308` |
| Ops | `scripts/backup.sh` / `scripts/restore.sh`, `make test-backup` (dump, restore into fresh DB, doctor, migrations at head, read-only reconcile, tables equal) | `522c8ed` |
| Alerts | `deploy/prometheus/rules.yaml` + promtool unit tests (`make test-alerts`); chart copy byte-identical | `c2d22c0` |
| Release | `make release-proof`: goreleaser snapshot (pinned tool module), ephemeral-key cosign sign/verify of checksums and an image in a 127.0.0.1 registry; nothing published | `b1a0b5c` |
| Docs | runbooks for spec 13.2 procedures 1-7, threat model, install-on-kubernetes guide with verification status | `c1aa03c`, `901ac53` |
| Review fixes | see below | `9558382`, `edf8895`, `39b5c05`, `4163a45` |

## Install on kind, step by step

Prerequisites: docker, kind, helm, kubectl, certutil (libnss3-tools), openssl, node (`.nvmrc`), go.

1. `make test-kind`. This does every step below and deletes the cluster on exit. Set `KEEP_CLUSTER=1` to keep it.
2. What it runs:
   1. It creates the kind cluster `leasegate-e2e-<pid>-<random>` from the pinned `kindest/node:v1.36.1@sha256:...`.
   2. It installs Traefik 42.4.0 and cert-manager v1.21.3 (images pinned by digest).
   3. It runs `kubectl apply -f tests/kind/pki.yaml` to set up the self-signed CA issuer and the `leasegate-tls` certificate.
   4. It runs `kubectl apply -f tests/kind/postgres.yaml -f tests/kind/dex.yaml`. These are TEST ONLY manifests.
   5. It creates the Secrets `leasegate-db`, `leasegate-dex` and `leasegate-audit`, and the ConfigMap `leasegate-groups` (staging only).
   6. It builds the embedded image and runs `kind load` on it.
   7. It runs `helm install leasegate deploy/helm/leasegate -n leasegate -f deploy/helm/leasegate/ci/kind-values.yaml --wait`.
   8. It seeds the database from `tests/fixtures/dev/seed.sql` and runs `helm upgrade` with the same values.
   9. It runs Playwright against `https://leasegate.test`. Chromium host-resolver-rules map that name and `dex.leasegate.test`
      to the kind port. Pods resolve both names through a CoreDNS rewrite to Traefik.
3. To run it by hand, see `docs/content/docs/install-on-kubernetes.md` ("Steps" and "kind specifics"). The production
   differences are `env: production`, `directory.mode: google`, a real issuer, a public certificate and no mock provider.
4. To enable monitoring, set `metrics.podMonitor.enabled=true` and also set
   `networkPolicy.metricsFrom=[{namespaceSelector: ...prometheus ns...}]`. The chart refuses to render without
   `metricsFrom`.

## Validation (one run, at `4163a45`)

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-integration` | 0 |
| `make test-kind` | 0 (cluster `leasegate-e2e-639354-32486`, 13/13 Playwright over https, cluster deleted) |
| `make security` | 0 |
| `make build` | 0 |
| `make test-backup` (extra, backup.sh changed) | 0 (`scopes_scanned=1 scopes_skipped=0 ... expired_unrevoked=2 revoke_overdue=1`) |
| `make test-alerts` (extra) | 0 |

`dist/leasegate version`: commit `4163a45`, policy
`sha256:639333baabf80be2ca2480a60b27ff61fbfe0f55e2ec046bb55e10a091f6f7e7`, `ui=embedded`. The `make dev` stack was not
touched, and no cloud, GitHub, Slack, Jira or SMTP calls were made.

## Codex review findings and resolution

| Sev | Finding | Resolution | Commit |
|---|---|---|---|
| High | `reconcile --read-only` silently skipped approved scopes with no enabled adapter, so a restore could exit 0 uninspected | Prints `scopes_scanned`/`scopes_skipped`; exit 1 naming each uncovered `provider/scope`. Integration test adds an uncovered aws scope and expects exit 1. Runbook updated | `9558382` |
| High | PodMonitor could not scrape through the default-deny NetworkPolicy (only 8080 open) | `networkPolicy.metricsFrom` opens 9090 to the scraper only; PodMonitor + NetworkPolicy without it fails to render. Chart-test asserts both | `39b5c05` |
| Medium | `backup.sh` predictable `.partial` file could keep loose perms or follow a symlink | `mktemp` (O_EXCL, 0600) beside the destination, then atomic `mv` | `4163a45` |
| Medium | `jobs.Status` (doctor init, migrate status) created `goose_db_version` on an empty DB, so restore then refused it | Checks `to_regclass('goose_db_version')` first; reports 0 without writing. Integration test asserts doctor leaves an empty DB with zero tables | `edf8895` |

## Backlog

- NetworkPolicy enforcement not proven on kind (kindnet); PodMonitor/PrometheusRule only templated (no operator CRDs on kind).
- Periodic worker drift scan still skips uncovered scopes silently (only the restore CLI fails); consider a gauge/alert.
- `make release-proof`, `test-dex`, `test-aws-local`, `docs` not rerun after the review fixes.
- No automated test for backup.sh temp-file permissions (verified by inspection and `make test-backup`).

## Owner-only blockers

- Real sandboxes and written mutation authorization for AWS, EKS, GitHub, Slack, Jira, SMTP.
- Managed PostgreSQL, Dex with the Google connector, a public certificate and the production issuer.
- Repo creation, tags, publishing (chart push, image push, signed release with tlog).
- BSL legal review; ADR-0015 to ADR-0020 acceptance; production pilot.
