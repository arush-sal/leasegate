# ADR-0002: Embedded OPA via `v1/rego` prepared queries, with independent Go guards

- Status: Accepted (owner, 2026-11-29) (was Proposed: Phase 0 spike, GATE-006)
- Requirements: OPA-001, OPA-002, OPA-003, TF-001, GATE-006; tests T-01, T-02, T-24, T-29, T-31

## Decision

1. Embed the official OPA Go library `github.com/open-policy-agent/opa/v1` (v1.22.4,
   same version as the pinned `opa` CLI in `tools/go.mod`) and use the **`v1/rego`
   prepared-query API**, not `v1/sdk`.
2. The policy bundle is compiled into the binary (`policies.Bundle`, `//go:embed all:leasegate all:data`;
   `all:` so files starting with `.` or `_` are embedded and hashed, never silently dropped).
   `policy.Load(ctx, fs.FS, timeout)` loads it with the OPA file loader over an `fs.FS`
   (same path semantics as `opa test`/`opa check`), compiles once in **strict** mode,
   requires every entrypoint rule to exist, and prepares one query per entrypoint with
   `rego.Strict` and `rego.StrictBuiltinErrors`. Any failure returns an error and a nil
   engine; a nil engine denies everything. No permissive fallback.
3. Each evaluation has its own timeout. The result must be exactly one value that decodes
   strictly with `encoding/json/v2` (unknown, miscased and duplicate keys rejected at every
   level, all six fields required, integer durations,
   enum-checked GitHub permissions, `group:`/`user:` approvers) into the decision contract
   (`schemas/policy-decision.json`). Anything else, including a panic, is a deny with code
   `DENY_POLICY_ERROR` and the cause recorded in `reasons`.
4. Every decision carries a server-generated decision ID (`crypto/rand.Text`), the
   entrypoint, and `policy_revision` = bundle digest. Rego cannot set `policy_revision`.
5. OPA allow is necessary, never sufficient. `internal/guard` does not import OPA and
   enforces, with an allow-all policy (spec 7.5 acceptance in `TestAllowAllPolicyStillBlocked`):
   - TF-001 and evidence freshness; any store read error (evidence, edge or parents) is `ErrOwnershipUnknown`;
   - canonical scope: `Store.EdgeParents` (server-side) is the source of an edge's parent
     resource keys. Evidence is checked for the union of those parents, the caller's
     `resource_keys` and the edge key; an edge with no parents is `ErrOwnershipUnknown`, and
     caller `resource_keys` that differ from the parents as a set (omitted or extra key) are
     `ErrScopeMismatch`. Policy input `resource.resource_keys` is the canonical set;
   - grants and emergency grants only onto an `ABSENT` edge. A write onto any existing edge
     (`OBSERVED` or `BROKER_OWNED`) is a provider upsert (GH-011/H5b, EKS K6b: the association
     key has no scope, so an incompatible scope is the same edge) and fails with `ErrEdgeExists`.
     Phase 1 sharing (T-05) is the one exception and writes nothing: `Operation.Share` adds a grant
     reference to a broker-owned `PRESENT_VERIFIED` assignment with no open drift, reported to policy
     as `BROKER_OWNED_VERIFIED` (the worker also requires the provider readback to equal the
     recorded post-state); every other guard still applies;
   - duration > 0 and the 3600 s emergency cap. `Authorize` range-checks the raw
     `duration_seconds` (`0 < s <= MaxInt64/1e9`) before converting, so a large negative value
     cannot wrap to a small positive `time.Duration`;
   - emergency and admin revoke require `Operation.Admin` (set by `Authorize` from the
     server-built `Actor.Roles`, never from policy output) and a non-blank reason. `Authorize`
     denies both with `ErrRoleStale` (and clears `Operation.Admin`) unless
     `Actor.GroupsVerifiedAt` is non-zero, not in the future and at most
     `Authorizer.MaxRoleAge` old (default `DefaultMaxRoleAge` = 5 min); `request.create` does not check it;
   - admin revoke requires a proven broker-owned removable edge.
   `policy.Authorizer.Authorize` reads the ownership store once, feeds that snapshot to both
   the policy input and the guard, and returns `errors.Join(roleErr, guardErr, policyErr)`.
   A nil `*Authorizer` denies with `DENY_POLICY_ERROR`.
   The Rego mirrors these as defence in depth: `lib.edge_absent` in request and emergency;
   emergency is capped at `min({3600, data.limits.emergency_max_seconds})` (data can lower the
   cap, never raise it), limited to `allowed_github_permissions` (no GitHub `admin`) and to
   providers with a configured limit, and returns that ceiling in `constraints`.
6. Owned expiry during an OPA outage uses `guard.Guard.AuthorizeOwnedRevocation`, which does
   not touch OPA and needs no admin or reason, but still requires the canonical-scope match,
   fresh `CONFIRMED_NON_TF` evidence and a broker-created, removable edge. It is not an allow-all policy path.

## Bundle digest algorithm

For every regular file in the bundle `fs.FS`, sorted by path in byte order, emit the line
`<hex sha256(content)>  <path>\n` (the `sha256sum` format). The digest is `sha256:` plus the
hex sha256 of those lines. File names containing a newline or backslash are rejected.

Single source of truth: `policy.Digest(policies.Bundle)`, computed by the binary from the bytes
actually embedded. It is what every decision records as `policy_revision` and what
`leasegate version` prints. The `-X main.policyDigest` ldflag is only the build's expected
value: when set, `version` exits 1 if it differs from the computed digest.
`scripts/policy-digest.sh` is the shell equivalent for release tooling, run from `policies/`:

```sh
find leasegate data -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
```

`TestDigestMatchesReleaseScript` runs the script on the real tree and requires byte-identical
output to `policy.Digest(policies.Bundle)`; `TestDigestMatchesShellAlgorithm` pins a value
produced by the pipeline above on a synthetic tree.

## Why `v1/rego` and not `v1/sdk`

| Concern | `v1/rego` prepared query | `v1/sdk` |
|---|---|---|
| Bundle source | Our embedded `fs.FS`, digest computed by us | Config-driven bundle plugin, discovery, remote download |
| Moving parts | Compiler + store + prepared query | Plugin manager, config, status/decision-log plugins |
| Fail-closed control | Every error path is ours to map to `DENY_POLICY_ERROR` | Must audit plugin readiness and reload semantics |
| Spec fit (7.4, section 0 item 8) | Known-good bundle in the image, no separate OPA server | Designed for remote bundle/control-plane deployments |

Signed remote bundles, hot reload and OPA decision logs are not needed for P0; we record
decisions in our own audit log. Revisit `v1/sdk` only if remote bundle distribution is required.

## Consequences and spec refinements

- `opa fmt --check` does not exist in OPA 1.22.4. The check-mode equivalent is
  `opa fmt --list --fail policies` (spec 7.4 asked to verify the flag).
- Spec 7.3 lists `policy_revision` inside the decision. Here the Rego output contract excludes
  it; Go sets it from the verified digest so a policy cannot claim a revision.
- Spec 7.3 sample `resource` uses provider IDs (`org_id`, `repo_id`). The spike uses canonical
  resource/edge keys from `docs/terraform-ownership.md` section 3, which the guard looks up;
  the parent keys are taken from the store, not the request.
  The input also carries `reason` and `context.decision_id`.
- Data under `policies/data/` mounts at `data.data.*` (OPA loader maps directories to paths).
- Regal does not read JSON data files; `.regal/config.yaml` declares `data.data.*` and
  `data.fixtures.**` for `unresolved-reference` (documented mechanism, not a rule disable).
- Fixtures under `policies/fixtures/{allow,deny,malformed}/<entrypoint>/<name>/input.json` are
  shared by `opa test` (as `data.fixtures`) and Go tests; they are not embedded.
- JSON Schema validation in tests uses OPA's `json.match_schema` (no extra dependency). That
  validator implements drafts 4/6/7; the schemas declare 2020-12 and only use keywords with
  identical meaning.

## Not done in the spike (later phases)

Account/org/cluster allowlists, exact-approved-diff check, live provider re-read before write,
catalog-driven resource resolution, schema validation of `policies/data` at load (hence the
hard-coded caps above), entrypoints for approval/provision/extension/configuration, bundle
signing. Also deferred to Phase 1: a reuse/extension path onto a `BROKER_OWNED` edge with an
exact-attribute match (Phase 1 added sharing as `BROKER_OWNED_VERIFIED`; extension is still
refused like any existing edge); refreshing
`groups_verified_at` per session (the session layer is not built, so Phase 0 only checks the
value it is given); a Go-side check of the
requested entitlement against the decision's `constraints` (enforced in Rego only today);
emergency catalog templates (spec line 186, Phase 5).
