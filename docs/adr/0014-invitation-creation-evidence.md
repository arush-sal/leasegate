# ADR-0014: Operation-bound creation evidence is mandatory for invitation providers

- Status: Accepted (owner, 2026-11-29) (was Proposed: Codex Phase 1 review; owner to accept)
- Requirements: SEC-003, CORE-005, T-13, T-14
- Evidence: `internal/providers/providers.go` (`ObservedState.CreatedByOperation`),
  `internal/providers/contract_test.go`, `internal/jobs/provision.go` (`applied`)

## Context

An edge that appears while an invitation is pending is adopted as broker-owned only when the readback
attributes it to the APPLY operation that issued the invitation (`ObservedState.CreatedByOperation ==
op.ID`). A recorded `OutcomeInvited` proves only that an invitation was issued, not that the present edge
came from accepting it: the same access can be added directly by external automation or through a team.
Without evidence every accepted invitation is held `AMBIGUOUS_OWNERSHIP`. That fails closed, but the
invitation flow never reaches `ACTIVE`.

## Decision

An adapter that can return `OutcomeInvited` **must** report operation-bound creation evidence:

1. The pending invitation reads back with `Invitation` set to the id `Apply` returned and
   `CreatedByOperation` set to the issuing operation.
2. The edge created by accepting that invitation reads back with `CreatedByOperation` set to the same
   operation. The adapter derives it from the provider's acceptance record (for example the accepted
   invitation id, which it maps to the operation that received it), never from attribute equality.

An adapter that cannot do this must not return `OutcomeInvited` for that target kind; the target is not
supported for invitation-based grants. Each such adapter runs the `invitedAcceptanceEvidence` conformance
check (`internal/providers/contract_test.go`) against its sandbox before it ships (Phase 4).

## Consequences

- No change to the worker: without evidence an edge is still never adopted (SEC-003), and LeaseGate still
  withdraws its own recorded invitation on rollback whatever the operation state.
- GitHub (Phase 4) must show that a collaborator edge maps back to the accepted repository invitation id.
  If the API cannot show this, GitHub invitations stay unsupported, or a separate ADR defines another proof.
