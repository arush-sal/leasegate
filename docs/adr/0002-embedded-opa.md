# ADR-0002: Embedded OPA via `v1/rego` prepared queries, with independent Go guards

- Status: Proposed (Phase 0 spike, GATE-006)
- Requirements: OPA-001, OPA-002, OPA-003, TF-001, GATE-006; tests T-01, T-02, T-24, T-29, T-31

## Decision

1. Embed the official OPA Go library `github.com/open-policy-agent/opa/v1` (v1.22.4,
   same version as the pinned `opa` CLI in `tools/go.mod`) and use the **`v1/rego`
   prepared-query API**, not `v1/sdk`.
2. The policy bundle is compiled into the binary (`policies.Bundle`, `//go:embed leasegate data`).
   `policy.Load(ctx, fs.FS, timeout)` loads it with the OPA file loader over an `fs.FS`
   (same path semantics as `opa test`/`opa check`), compiles once in **strict** mode,
   requires every entrypoint rule to exist, and prepares one query per entrypoint with
   `rego.Strict` and `rego.StrictBuiltinErrors`. Any failure returns an error and a nil
   engine; a nil engine denies everything. No permissive fallback.
3. Each evaluation has its own timeout. The result must be exactly one value that decodes
   strictly (unknown fields rejected, all six fields required, integer durations,
   enum-checked GitHub permissions, `group:`/`user:` approvers) into the decision contract
   (`schemas/policy-decision.json`). Anything else, including a panic, is a deny with code
   `DENY_POLICY_ERROR` and the cause recorded in `reasons`.
4. Every decision carries a server-generated decision ID (`crypto/rand.Text`), the
   entrypoint, and `policy_revision` = bundle digest. Rego cannot set `policy_revision`.
5. OPA allow is necessary, never sufficient. `internal/guard` does not import OPA and
   enforces TF-001, evidence freshness, the 3600 s emergency cap and owned-edge proof.
   `policy.Authorizer.Authorize` reads the ownership store once, feeds that snapshot to both
   the policy input and the guard, and returns `errors.Join(guardErr, policyErr)`.
6. Owned expiry during an OPA outage uses `guard.Guard.AuthorizeOwnedRevocation`, which does
   not touch OPA and still requires fresh `CONFIRMED_NON_TF` evidence and a broker-created,
   removable edge. It is not an allow-all policy path.

## Bundle digest algorithm

For every regular file in the bundle `fs.FS`, sorted by path in byte order, emit the line
`<hex sha256(content)>  <path>\n` (the `sha256sum` format). The digest is `sha256:` plus the
hex sha256 of those lines. File names containing a newline or backslash are rejected. Shell
check, from `policies/`:

```sh
find leasegate data -type f | LC_ALL=C sort | xargs sha256sum | sha256sum
```

`policy.Digest` is covered by a test against a value produced by this command.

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
  resource/edge keys from `docs/terraform-ownership.md` section 3, which the guard looks up.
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
catalog-driven resource resolution, schema validation of `policies/data` at load, entrypoints
for approval/provision/extension/configuration, bundle signing.
