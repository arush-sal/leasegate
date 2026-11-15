# Requirements trace

Authoritative ledger: spec section 2 (local handoff file, not committed). This file
tracks status per phase. Status values: `NOT STARTED`, `SPIKE` (Phase 0 proof only),
`DOCUMENTED` (research/design, no code), `PENDING-SANDBOX` (needs owner-authorized
tenant), `DONE`.

| ID | Phase 0 status | Evidence |
|---|---|---|
| CORE-005 | DOCUMENTED | docs/grant-ownership.md |
| CORE-006 | SPIKE | internal/jobs, tests/integration/river, ADR-0004 |
| CORE-007 | SPIKE (rescue worst case ~45s: election + 30s tick; one run observed 19.3s) | docs/river-oss-vs-pro.md |
| ID-001 | SPIKE (mock issuer + local Dex) | internal/auth/oidc, ADR-0005 |
| ID-002 | SPIKE (GroupVerifier interface + fake) | internal/auth/policy |
| ID-003 | DOCUMENTED (Dex sub encoding caveat) | ADR-0005 |
| IAM-001..006 | DOCUMENTED / PENDING-SANDBOX (GATE-002) | docs/provider-capability-matrix.md |
| EKS-001..003 | DOCUMENTED / PENDING-SANDBOX (GATE-003) | docs/provider-capability-matrix.md |
| GH-001..025 | DOCUMENTED / PENDING-SANDBOX (GATE-004) | docs/provider-capability-matrix.md |
| TF-001 | SPIKE (Go guard, allow-all bypass test) | internal/guard, internal/policy/authorize_test.go |
| TF-002 | DOCUMENTED | docs/terraform-ownership.md |
| SEC-003 | DOCUMENTED + SPIKE (owned-edge revoke guard) | internal/guard, docs/grant-ownership.md |
| OPA-001 | SPIKE (v1/rego prepared query) | internal/policy, ADR-0002 |
| OPA-002 | SPIKE (request, emergency, admin entrypoints; digest in decision) | policies/, internal/policy |
| OPA-003 | SPIKE (fail closed; owned revoke during outage) | internal/policy/authorize_test.go |
| OPS-001 | SPIKE (SQL overdue detector, priority revoke after restart) | internal/jobs |
| REL-001 | SPIKE (local; WS-G merged) | .goreleaser.yaml, Makefile |
| REL-002 | SPIKE (local; WS-G merged) | deploy/helm |
| GATE-001 | DOCUMENTED, PENDING owner TF state exports | docs/terraform-ownership.md, tests/sandbox |
| GATE-002..004 | PENDING-SANDBOX | tests/sandbox/README.md |
| GATE-005 | SPIKE (mock) + PENDING real tenant | internal/auth, tests/sandbox |
| GATE-006 | SPIKE (local); not a gate pass. Remaining gaps: no real-provider sandbox run (GATE-002..004 pending), guards only exercised via `policy.Authorize`, not an API/worker path | internal/policy, internal/guard |

Spec tests covered by Phase 0 spikes: T-01, T-02, T-24, T-25 (job-level), T-29, T-31.
All others NOT STARTED.
