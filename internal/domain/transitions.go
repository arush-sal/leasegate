package domain

import (
	"fmt"
	"slices"
)

// Transition is one allowed edge of a state machine. Side conditions (guard
// results, timestamps, reasons) are enforced by the caller and DB CHECKs.
type Transition[S ~string] struct {
	From  S
	Event Event
	To    S
	By    []ActorKind
}

var (
	user   = []ActorKind{ActorUser}
	userAd = []ActorKind{ActorUser, ActorAdmin}
	worker = []ActorKind{ActorWorker}
	system = []ActorKind{ActorSystem}
)

// RequestTransitions is the request state machine. Create inserts
// PENDING_APPROVAL (or APPROVED when policy requires no approval / emergency).
var RequestTransitions = []Transition[RequestState]{
	{RequestDraft, EventSubmit, RequestPendingApproval, user},
	{RequestDraft, EventCancel, RequestCancelled, user},
	{RequestPendingApproval, EventApprove, RequestApproved, user},
	{RequestPendingApproval, EventReject, RequestRejected, user},
	{RequestPendingApproval, EventCancel, RequestCancelled, userAd},
	{RequestPendingApproval, EventTimeout, RequestTimedOut, system},
	{RequestApproved, EventCancel, RequestCancelled, userAd},
	{RequestApproved, EventBlock, RequestBlocked, worker},
}

// GrantTransitions is the grant state machine (docs/phase-1-plan.md F.2).
var GrantTransitions = func() []Transition[GrantState] {
	t := []Transition[GrantState]{
		{GrantPlanned, EventPreflight, GrantPreflight, worker},
		{GrantPreflight, EventPass, GrantProvisioning, worker},
		{GrantPreflight, EventShare, GrantVerifying, worker},
		{GrantPreflight, EventBlock, GrantBlocked, worker},
		{GrantProvisioning, EventApplied, GrantVerifying, worker},
		{GrantProvisioning, EventInvited, GrantInvited, worker},
		{GrantProvisioning, EventBlock, GrantBlocked, worker},
		{GrantInvited, EventAccepted, GrantVerifying, worker},
		{GrantInvited, EventRollback, GrantRevoking, []ActorKind{ActorWorker, ActorUser}},
		{GrantVerifying, EventVerified, GrantActive, worker},
		{GrantVerifying, EventRollback, GrantRevoking, []ActorKind{ActorUser, ActorWorker}},
		{GrantActive, EventExpire, GrantExpired, system},
		{GrantActive, EventRevoke, GrantRevoking, []ActorKind{ActorUser, ActorAdmin, ActorWorker}},
		{GrantExpired, EventRevoke, GrantRevoking, []ActorKind{ActorUser, ActorAdmin, ActorWorker}},
		{GrantRevoking, EventRevokeSent, GrantVerifyRevoke, worker},
		{GrantRevokeOverdue, EventRevokeSent, GrantVerifyRevoke, worker},
		{GrantRevoking, EventReleaseShared, GrantReleased, worker},
		{GrantRevokeOverdue, EventReleaseShared, GrantReleased, worker},
		{GrantVerifyRevoke, EventRevokeVerified, GrantRevoked, worker},
		{GrantVerifyRevoke, EventRetry, GrantRevoking, worker},
		{GrantRevokeOverdue, EventRetry, GrantRevoking, []ActorKind{ActorAdmin, ActorWorker}},
		{GrantPlanned, EventCancel, GrantCancelled, userAd},
		{GrantPreflight, EventCancel, GrantCancelled, userAd},
		{GrantBlocked, EventCancel, GrantCancelled, userAd},
		{GrantBlocked, EventAdminRetry, GrantPreflight, []ActorKind{ActorAdmin}},
	}
	for _, s := range GrantStates {
		if s.OverdueWatched() {
			t = append(t, Transition[GrantState]{s, EventOverdue, GrantRevokeOverdue, system})
		}
	}
	return t
}()

// NextRequest returns the state reached from `from` by ev triggered by `by`.
func NextRequest(from RequestState, ev Event, by ActorKind) (RequestState, error) {
	return next(RequestTransitions, from, ev, by)
}

// NextGrant returns the state reached from `from` by ev triggered by `by`.
func NextGrant(from GrantState, ev Event, by ActorKind) (GrantState, error) {
	return next(GrantTransitions, from, ev, by)
}

func next[S ~string](table []Transition[S], from S, ev Event, by ActorKind) (S, error) {
	for _, t := range table {
		if t.From == from && t.Event == ev {
			if !slices.Contains(t.By, by) {
				return "", fmt.Errorf("%w: %s-%s not allowed for %s", ErrIllegalTransition, from, ev, by)
			}
			return t.To, nil
		}
	}
	return "", fmt.Errorf("%w: %s-%s", ErrIllegalTransition, from, ev)
}
