---
title: Policy (OPA)
weight: 4
---

Policies live in `policies/` and are embedded in the binary; `leasegate version` prints the policy digest and refuses to run
when it differs from the digest stamped at build time.

Entrypoints: `request` and `approval` decisions are evaluated per request with a timeout (`LEASEGATE_POLICY_EVAL_TIMEOUT`).
The `configuration` entrypoint arrives with the first configuration endpoint in Phase 2.

Quality gates: `make test-policy` runs `opa fmt`, `opa check --strict`, `opa test` and Regal.

## Terraform-managed targets

LeaseGate does not read Terraform state. A resource carrying the admin-configured **discovery tag** for its provider scope is protected. A resource is mutation-eligible only if it is discovered, admin-selected
`MANAGEABLE`, not tag-protected and its evidence is fresh. The tag wins over selection; everything else fails closed. Edges
(memberships, attachments) inherit the worst class of their parents. See ADR-0012.
