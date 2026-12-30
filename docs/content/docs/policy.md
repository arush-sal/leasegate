---
title: Policy (OPA)
weight: 4
---

Policies live in `policies/` and are embedded in the binary; `leasegate version` prints the policy (bundle) digest and
refuses to run when it differs from the digest stamped at build time.

Entrypoints: `request` and `approval` decisions are evaluated per request with a timeout (`LEASEGATE_POLICY_EVAL_TIMEOUT`).
The `configuration` entrypoint arrives with the first configuration endpoint in Phase 2.

Quality gates: `make test-policy` runs `opa fmt`, `opa check --strict`, `opa test` and Regal.

## Policy data: who may approve

The embedded bundle names **no approver group**. Each deployment says who may approve in a policy data overlay: a YAML or
JSON file named by `LEASEGATE_POLICY_DATA_FILE` (chart: `policy.data`, mounted on api and worker). Without it every
request is denied with the reason `no approver group configured`.

```yaml
approver_groups: ["group:approvers@example.com"]            # global default
approver_groups_by_provider:                                # aws | eks | github | mock
  eks: ["group:k8s-approvers@example.com"]
approver_groups_by_scope:                                   # approved scope key
  "111122223333": ["group:acct-approvers@example.com"]     # aws: account id
  aws/111122223333/eks/<region>/prod-cluster: ["group:prod-approvers@example.com"]   # eks: cluster key
  github/<numeric-org-id>: ["group:gh-approvers@example.com"]                         # github: org key
approver_groups_by_catalog:                                 # catalog item id (policies/data/catalog.json)
  read-logs: ["group:logs-approvers@example.com"]
```

- Entries are `group:<email>`, `user:<email>` or `user:<google_sub>`. `user:<email>` matches the approver's verified
  login email (lowercase only). An email can be reassigned to another person inside a Workspace while a `sub` cannot;
  use `user:<google_sub>` where that matters. Unknown fields, duplicate keys or entries, unknown providers and
  malformed entries make api, worker and doctor refuse to start.
- **Precedence (REPLACE):** a request's required approvers are the most specific list that matches it: catalog item, then
  scope, then provider, then global `approver_groups`. Lists are not merged.
- A specific rule with an empty list is a configuration error (it would leave the request with nobody who may approve);
  remove the rule instead.
- The resolved approvers are stored on the request when it is created (changing the overlay does not move pending
  requests) and shown as **Approvers** on the request page; the create response carries them as `required_approvers`.
- An approver needs the approver role (`LEASEGATE_AUTH_APPROVER_USERS` / `_GROUPS`) **and** membership in one of the
  request's groups (or to be named as `user:<sub>` / `user:<email>`). The session only carries groups that are configured
  in `LEASEGATE_AUTH_*_GROUPS`, so **every group in the overlay must also be in `LEASEGATE_AUTH_APPROVER_GROUPS`** (or
  `LEASEGATE_AUTH_ADMIN_GROUPS`), and **every `user:<email>` must be in `LEASEGATE_AUTH_APPROVER_USERS`** (or
  `LEASEGATE_AUTH_ADMIN_USERS`). With `LEASEGATE_DIRECTORY_MODE=none` the overlay may not name groups at all.

`leasegate doctor` checks this: it **fails** in production and staging (warns in dev) when `approver_groups` is empty, and
when an overlay group is in neither `LEASEGATE_AUTH_APPROVER_GROUPS` nor `LEASEGATE_AUTH_ADMIN_GROUPS`, when a
`user:<email>` is in neither `LEASEGATE_AUTH_APPROVER_USERS` nor `LEASEGATE_AUTH_ADMIN_USERS`, and when the directory mode
is `none` but the overlay names groups. api and worker log
the same findings as warnings at startup.

### Digests

- **Bundle digest**: the embedded `policies/` tree (`scripts/policy-digest.sh`); this is what releases pin
  (`POLICY_DIGEST`, `leasegate version`, image label) and what the build check compares.
- **Effective digest**: `sha256:` + hex sha256 of `<bundle digest>` + `\n` + the overlay's canonical JSON (sorted keys,
  empty fields omitted, no whitespace). Without an overlay it equals the bundle digest. It is recorded on every policy
  decision and approval (`policy_revision`), shown by `GET /api/v1/version` and the admin config, printed by
  `leasegate doctor` (`INFO policy: bundle ... effective ...`), logged at startup and audited once per process start
  (`policy.loaded`, entity type `policy`, payload: both digests and the overlay).

## Terraform-managed targets

LeaseGate does not read Terraform state. A resource carrying the admin-configured **discovery tag** for its provider scope is protected. A resource is mutation-eligible only if it is discovered, admin-selected
`MANAGEABLE`, not tag-protected and its evidence is fresh. The tag wins over selection; everything else fails closed. Edges
(memberships, attachments) inherit the worst class of their parents. See ADR-0012.
