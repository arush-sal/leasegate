# Requirements trace

Authoritative ledger: spec section 2 (local handoff file, not committed). This file
tracks status per phase. Status values: `NOT STARTED`, `SPIKE` (Phase 0 proof only),
`DOCUMENTED` (research/design, no code), `PENDING-SANDBOX` (needs owner-authorized
tenant), `DONE`.

| ID | Phase 0 status | Evidence |
|---|---|---|
| CORE-005 | SPIKE->P1 MOCK (write-proof + readback before ACTIVE/REVOKED, invitation cancel+verify) | internal/jobs, tests/integration/river |
| CORE-006 | SPIKE | internal/jobs, tests/integration/river, ADR-0004 |
| CORE-007 | SPIKE (rescue worst case ~45s: election + 30s tick; one run observed 19.3s) | docs/river-oss-vs-pro.md |
| ID-001 | P1 DONE locally (Dex login, group restriction, sessions; real Google tenant pending GATE-005) | internal/auth/**, make test-dex, ADR-0010 |
| ID-002 | P1 (admin/approver/auditor via email + Google Directory verifier, httptest only) | internal/auth/policy, internal/auth/googledir |
| ID-003 | P2 FAKE (admin-reviewed IAM mapping by unique ID; active mapping required at request, approval, preflight and every APPLY write; recreated user = new principal) | internal/api/admin.go, internal/jobs/awsiam.go, ADR-0005, ADR-0016 |
| IAM-001..006 | P2 FAKE (iamfake; matrix I1-I5, I7, I9, I11 implemented; I10 deferred; I6/I8/I12/I13 unreachable) / PENDING-SANDBOX (GATE-002) | internal/providers/awsiam, internal/iampolicy, internal/jobs, ADR-0015, ADR-0016 |
| EKS-001..003 | DOCUMENTED / PENDING-SANDBOX (GATE-003) | docs/provider-capability-matrix.md |
| GH-001..025 | DOCUMENTED / PENDING-SANDBOX (GATE-004) | docs/provider-capability-matrix.md |
| TF-001 | P1 (guard at API and worker mutation points; evidence = discovery tag / admin selection); P2 admin selection API/UI, derived IAM edge parents, broker-policy protection before revoke | internal/guard, internal/api, internal/jobs, ADR-0012, ADR-0016 |
| TF-002 | DOCUMENTED (owner 2026-11-15: no TF state ingestion; tag or admin selection) | docs/terraform-ownership.md, ADR-0012 |
| SEC-003 | DOCUMENTED + SPIKE (owned-edge revoke guard) | internal/guard, docs/grant-ownership.md |
| OPA-001 | SPIKE (v1/rego prepared query) | internal/policy, ADR-0002 |
| OPA-002 | SPIKE (request, emergency, admin entrypoints; digest in decision) | policies/, internal/policy |
| OPA-003 | SPIKE (fail closed; owned revoke during outage) | internal/policy/authorize_test.go |
| OPS-001 | SPIKE (SQL overdue detector, priority revoke after restart) | internal/jobs |
| REL-001 | SPIKE (local; WS-G merged) | .goreleaser.yaml, Makefile |
| REL-002 | SPIKE (local; WS-G merged) | deploy/helm |
| GATE-001 | REDEFINED by owner: prove discovery-tag + admin-selection classification (mock proven; real provider tags pending GATE-002..004) | ADR-0012 |
| GATE-002..004 | PENDING-SANDBOX | tests/sandbox/README.md |
| GATE-005 | SPIKE (mock) + PENDING real tenant | internal/auth, tests/sandbox |
| GATE-006 | SPIKE (local); not a gate pass. Remaining gaps: no real-provider sandbox run (GATE-002..004 pending), guards only exercised via `policy.Authorize`, not an API/worker path | internal/policy, internal/guard |

Phase 1 (mock level): T-01, T-02, T-04, T-05, T-13, T-24, T-25, T-26, T-28, T-29, T-31, T-32; OPA-001..003, CORE-006, OPS-001 exercised through API + worker paths; FLOW-001/002/004/005, ID-004, SEC-001/003, REL-001 (workflows locally linted only).

Phase 2 (fake IAM, PostgreSQL integration): T-04, T-05, T-06, T-07, T-08, T-26, T-30; IAM-001..006, ID-003,
SEC-003 (no claim of preexisting access; attachment ownership only from the recorded APPLY outcome), OPA-002
(configuration entrypoint). Exit gate PENDING-SANDBOX: needs an AWS sandbox account and written mutation
authorization. Report: `docs/phase-reports/phase-2.md`.

Spec tests covered by Phase 0 spikes: T-01, T-02, T-24, T-25 (job-level), T-29, T-31.
All others NOT STARTED.
