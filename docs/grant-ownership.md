# Broker grant ownership model (Phase 0, proposed)

Status: PROPOSED design. Nothing here was exercised against a real AWS account,
EKS cluster or GitHub organization. All provider behavior cited comes from
`docs/provider-capability-matrix.md` (documentation only, accessed 2026-11-15).

Scope: how LeaseGate decides that a provider assignment edge is *broker owned*,
how several grants share one edge, and when (if ever) the broker may remove it.
TF-001 is applied before every rule below and is never relaxed by them.

Spec refs: 4.1, 4.2, 8.1, 8.2 (invariants 4-7), 8.3, 9.2-9.5, 14.2, 17.
Test refs: T-02, T-04, T-05, T-09, T-12, T-16, T-22, T-23, T-25, T-26, T-30, T-32.

## 1. Terms

| Term | Meaning | Table (spec 8.1) |
|---|---|---|
| Edge | One provider assignment, identified by a canonical edge key (see `docs/terraform-ownership.md` section 3) | `provider_assignments` |
| Broker-owned edge | Edge proven absent immediately before a broker write, then verified present after it | `provider_assignments.broker_created = true` |
| Observed edge | Edge that existed before the broker looked; never owned, never removed | `provider_assignments.broker_created = false` |
| Grant ref | One grant's dependency on one edge; independent of ownership | `grant_assignment_refs` |
| Operation | Immutable intent record written *before* any remote call | `provider_operations` |

## 2. Absent-before-write proof (ownership acquisition)

All steps run while holding the per-edge lock (advisory lock or row lock on the
canonical edge key, spec 8.3). No DB transaction is held open across the remote call;
the lock is a lease that survives via the operation record.

| Step | Action | Fails closed when |
|---|---|---|
| 1 | Resolve canonical resource keys + edge key for the target | Key cannot be derived from immutable provider IDs |
| 2 | Terraform guard: parent resources and edge are `CONFIRMED_NON_TF` with fresh evidence | Any `PROTECTED_TF`, `UNKNOWN`, or stale (T-01, T-02) |
| 3 | Live readback of the exact edge (matrix "readback" column) | Read error, throttling exhausted, or ambiguous result |
| 4 | Edge present -> record observed edge, no ownership, no write (T-04, T-16) | n/a (this is the safe outcome) |
| 5 | Edge absent -> persist `provider_operations` row: op ID, edge key, pre-snapshot hash, expected post-state, approved diff hash | DB write fails |
| 6 | Remote write (one call, no retries that change semantics) | Auth/denied/policy error -> BLOCKED, not retry (spec 8.3) |
| 7 | Readback until expected post-state observed or timeout (eventual consistency) | Timeout -> VERIFYING with alert; never ACTIVE |
| 8 | Persist `provider_assignments(broker_created=true, owned_since, op_id, evidence_digest)` + grant ref; grant -> ACTIVE | n/a |

Provider-specific absence predicates (summary; details in matrix):

| Provider edge | "Absent" requires all of |
|---|---|
| IAM user-policy attachment | Policy ARN not in `ListAttachedUserPolicies(user)` |
| IAM group membership | Group not in `ListGroupsForUser(user)` |
| EKS access entry | `DescribeAccessEntry` returns ResourceNotFound for (cluster, principalArn) |
| EKS policy association | Policy ARN not in `ListAssociatedAccessPolicies(cluster, principal)` (any scope) |
| GitHub direct collaborator | User not in `collaborators?affiliation=direct` AND no open repo invitation for the user |
| GitHub team membership | `GET team memberships/{user}` is 404 (neither `active` nor `pending`) AND team is not IdP-synced AND user is already an org member |

Residual race (documented, not solved): AWS IAM, EKS association and GitHub writes
have no conditional (compare-and-set) form. An external actor can create the same
edge between step 3 and step 6; the broker write then succeeds as a no-op and the
broker would wrongly claim ownership. Mitigations, all PROPOSED:

- Keep the step 3 -> 6 window short (no human or queue wait inside it).
- Use provider signals that distinguish create from no-op where they exist
  (GitHub collaborator `201` invitation vs `204`; EKS `CreateAccessEntry`
  `ResourceInUseException`). A no-op signal => record as observed edge, not owned.
- Periodic reconciliation may corroborate the write with provider audit logs
  (AWS CloudTrail `LookupEvents`, GitHub org audit log) where the owner enables
  read access. Not required for P0; listed as an open question.

## 3. Shared edges and transactional dependency refs

Rule: one `provider_assignments` row per edge key (unique index
`(provider, edge_key)`); many `grant_assignment_refs` rows per assignment. No global
counter column (spec 8.1).

A new grant may attach a ref to an existing broker-owned edge only if, under the
edge lock, all hold:

| Check | Why |
|---|---|
| Assignment `broker_created = true` and state `PRESENT_VERIFIED` | Never attach to observed or in-revocation edges |
| Live readback still equals recorded post-state (exact attributes) | Detect drift before reuse |
| Exact attribute match: same policy ARN; same EKS `accessScope` (type + namespace set); same GitHub permission/role_name | Never widen or overwrite (T-10, spec 4.5) |
| Terraform guard fresh `CONFIRMED_NON_TF` | TF-001 |
| No drift event open on the edge | Externally modified edges are not reusable |

If the existing broker-owned edge differs in any attribute, the request is BLOCKED
with a conflict reason; the broker does not modify the edge (T-10).

## 4. Revocation and last-reference check

Per grant expiry/surrender/admin-revoke, in one short DB transaction holding the
edge row lock (`SELECT ... FOR UPDATE`):

1. Mark this grant's ref `RELEASED`.
2. Count refs still `ACTIVE` on the edge.
3. If count > 0: do not touch the provider. Grant ends with reason `RELEASED_SHARED`
   (access continues under the named remaining grant(s)). See finding O-1 below.
4. If count = 0: set assignment state `REVOKING` and persist a revoke operation
   (op ID, expected pre-state). Commit. New grants cannot attach to a `REVOKING`
   edge; they wait for `REMOVED_VERIFIED` and then follow section 2 again.

Remote phase (outside the DB transaction, edge lock lease still held):

| Step | Action | On failure |
|---|---|---|
| R1 | Terraform guard fresh `CONFIRMED_NON_TF` for edge and parents | Hold, section 5 |
| R2 | Live readback equals recorded broker post-state | Mismatch -> drift, hold, section 5 |
| R3 | Provider-specific safety (GitHub team: no external members, no extra repos; EKS entry delete: zero associations, broker-created entry, type `STANDARD`) | Hold, section 5 |
| R4 | Remote delete of exactly that edge | Transient -> retry with backoff; denied -> hold |
| R5 | Readback until absent | Still present -> not REVOKED, retry + alert (T-26) |
| R6 | Assignment `REMOVED_VERIFIED`; grant `REVOKED`; IAM role grants show STS residual window | n/a |

Finding O-1 (refines spec): CORE-005 says REVOKED requires proof the assignment no
longer exists. The first of two grants sharing an edge (T-05) cannot satisfy that.
Proposal: terminal grant reason `RELEASED_SHARED`, displayed as "your grant ended;
identical access remains under grant G until T". Owner to confirm naming/state.

## 5. Ambiguous shared revocation (Round 38) - owner-confirmed rule

**Owner-confirmed on 2026-11-29 ("keep").** Round 38 was skipped in the original
interview (spec 4.2, 17); the owner later confirmed the conservative default below as
the rule.

Ambiguity triggers (any one):

| ID | Trigger |
|---|---|
| A1 | Live edge differs from recorded broker post-state (permission level, scope, role) |
| A2 | Terraform evidence now `PROTECTED_TF` (edge adopted/imported) or `UNKNOWN`/stale |
| A3 | Ownership record incomplete (crash recovery could not prove broker write, section 6) |
| A4 | External dependency observed: GitHub temporary team gained external member or repo (T-22); EKS entry gained non-broker associations; IAM temporary role/policy gained external attachments |
| A5 | Provider cannot express a separately removable broker edge (e.g. GitHub direct collaborator edge also granted independently, indistinguishable at API level) (T-23) |

Behavior on any trigger:

| Aspect | Default |
|---|---|
| Provider action | None. Edge is left in place (preserve possibly-external access) |
| Grant state | `REVOKE_OVERDUE`, reason `AMBIGUOUS_OWNERSHIP` + trigger ID; never `REVOKED` (T-32) |
| Severity | Critical; immediate alert to admins on all configured channels; assigned operator |
| User-visible status | "Expired - NOT revoked - manual review" |
| Retry | No automatic delete retry; periodic re-evaluation may clear A2 (fresh non-TF evidence) only |
| Resolution | Admin with recorded reason + evidence chooses: (a) evidence proves broker-only and non-TF -> normal section 4 remote phase; (b) mark edge externally owned -> broker drops ownership, edge kept, grant terminal `RELEASED_TO_EXTERNAL` (not REVOKED). (a) is impossible while `PROTECTED_TF` |
| Audit | Every trigger, alert, resolution and actor is an immutable audit event |

## 6. Crash-after-write recovery (T-25, T-30)

Operation states: `INTENT` -> `SENT` -> `CONFIRMED` | `NOT_APPLIED` | `AMBIGUOUS`.
Recovery runs before any new write on the same edge key.

| Persisted op state | Live readback | Recovery action |
|---|---|---|
| `INTENT`/`SENT` (apply) | Edge present, equals expected post-state | `CONFIRMED`; create broker-owned assignment with evidence `recovered_via_readback` + op ID; residual race of section 2 applies |
| `INTENT`/`SENT` (apply) | Edge absent | `NOT_APPLIED`; may re-apply only after a full fresh section 2 preflight |
| `INTENT`/`SENT` (apply) | Edge present, differs from expected | `AMBIGUOUS` -> section 5 (A3) |
| `INTENT`/`SENT` (apply, GitHub collaborator) | Open invitation for (repo, user) created after intent time | Bind invitation ID; grant `INVITED` |
| `INTENT`/`SENT` (revoke) | Edge absent | `CONFIRMED`; `REMOVED_VERIFIED` |
| `INTENT`/`SENT` (revoke) | Edge present | Re-run section 4 remote phase from R1 (never a blind repeat DELETE) |
| DB restored from stale snapshot (T-30) | Any | Full read-only reconcile of every known edge before any write; unknown present edges become observed, never owned |

Never execute a compensating delete against an edge whose ownership is not proven
(spec 9.5).

## 7. Open questions for the owner

Q1, Q3 and Q4 are still open; Q2 was resolved on 2026-11-29.

1. Accept `RELEASED_SHARED` and `RELEASED_TO_EXTERNAL` as terminal grant outcomes distinct from `REVOKED`?
2. RESOLVED 2026-11-29: owner kept the Round 38 default (section 5).
3. Stale Terraform evidence at *revoke* time: hold (current proposal, consistent with "stale => block") or allow deletion of a broker-created edge? Holding trades expiry latency for TF-001 safety.
4. Is read access to CloudTrail / GitHub audit log acceptable to corroborate create-vs-no-op (section 2 residual race)?
