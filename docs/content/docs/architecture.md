---
title: Architecture
weight: 2
---

```mermaid
flowchart LR
  U[Web UI] --> API[Go API]
  API --> D[Dex / OIDC]
  API --> OPA[Embedded OPA decision]
  API --> PG[(PostgreSQL: state, audit chain, outbox, River)]
  PG --> W[Worker: River jobs]
  W --> G[Guard]
  G --> P[Provider adapters]
  P --> W
```

| Component | Role |
|---|---|
| API (`leasegate serve`) | Sessions, authorization, request lifecycle, audit and outbox writes |
| Worker (`leasegate worker`) | Grants, expiry, revocation, reconciliation (River OSS on PostgreSQL) |
| Guard | Deny-by-default check before every provider mutation, in API and worker paths |
| Policy | OPA bundle embedded in the binary; digest recorded in every decision |
| Audit | Hash-chained append-only rows; DB rejects UPDATE and DELETE |
| Providers | AWS IAM, EKS and GitHub (real, opt-in); mock and fakes for development |

State changes use conditional transitions on a version column; a stale write returns `ErrConcurrentStateChanged`.
Notifications and audit rows are written in the same transaction as the state change.

Slack, Jira and email intake and delivery are implemented and optional; Dex and PostgreSQL are separate deployments, never bundled in the binary.
