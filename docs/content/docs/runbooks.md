---
title: Runbooks
weight: 6
---

## Readiness fails

`/health/ready` returns 503 when the database is unreachable, the policy bundle is not loaded or migrations are behind.
Run `leasegate doctor`, then `leasegate migrate`.

## REVOKE_OVERDUE alert

A revocation did not verify, evidence was stale or ownership was ambiguous. No automatic retry widens access. Refresh
discovery evidence or resolve ownership, then let the worker retry; an admin can revoke early with a reason.

## Dead-lettered jobs

Discarded River jobs are archived and retained (`LEASEGATE_JOBS_DISCARDED_RETENTION`, 30 days). Inspect the archive before
re-enqueueing.

## Audit chain verification

Verify the chain after an incident or restore; a break means tampering or a restore from a mismatched backup. Do not repair
rows by hand.
