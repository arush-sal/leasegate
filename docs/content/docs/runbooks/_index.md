---
title: Runbooks
weight: 6
---

## Readiness fails

`/health/ready` returns 503 when the database is unreachable, the policy bundle is not loaded or migrations are behind.
Run `leasegate doctor`, then `leasegate migrate`.

## REVOKE_OVERDUE alert

A revocation did not verify, evidence was stale or ownership was ambiguous. No automatic retry widens access. Refresh
discovery evidence or resolve ownership, then retry the held revocation from the grant page; when access must end now,
an admin can force revoke it. See [Admin recovery]({{< relref "admin-recovery.md" >}}).

## Dead-lettered jobs

Discarded River jobs are archived and retained (`LEASEGATE_JOBS_DISCARDED_RETENTION`, 30 days). Inspect the archive before
re-enqueueing; a discarded revoke job is re-queued with **Retry revoke** on the grant page.

## Audit chain verification

Verify the chain after an incident or restore; a break means tampering or a restore from a mismatched backup. Do not repair
rows by hand.

## Procedures

- [PostgreSQL PITR and backup restore]({{< relref "pitr-restore.md" >}})
- [Worker restart during a grant]({{< relref "worker-restart-mid-grant.md" >}})
- [Provider outage]({{< relref "provider-outage.md" >}})
- [Key rotation]({{< relref "key-rotation.md" >}})
- [Release rollback]({{< relref "rollback.md" >}})
- [Emergency revocation]({{< relref "emergency-revocation.md" >}})
- [Drift review]({{< relref "drift-review.md" >}})
- [Admin recovery: held revokes, force revoke, end all]({{< relref "admin-recovery.md" >}})
- [Discovery status]({{< relref "discovery.md" >}})

Commands below use an already configured operator environment. Run LeaseGate CLI checks with the target database and
provider configuration; do not print configuration or credentials. SQL blocks are read-only and belong in an authenticated
SQL console. Kubernetes examples assume release and namespace `leasegate`, as in the install guide; substitute the actual
names and saved replica counts. Deployment names follow `deploy/helm/leasegate/templates/api.yaml` and
`deploy/helm/leasegate/templates/worker.yaml`.

Kubernetes/Helm lifecycle commands and provider CLI examples are operator examples, not a tested incident automation
script. Their live behavior has not been verified against a real cluster or provider. Backup/restore and read-only
reconcile are exercised by `make test-backup`, the alert rules by `make test-alerts`, signing by `make release-proof`.
