package jobs

import (
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
)

// Revoke operations (RevokeArgs.Op).
const (
	RevokeExpire      = "expire"
	RevokeSurrender   = "surrender"
	RevokeAdminRevoke = "admin_revoke"
	RevokeRollback    = "rollback"
	// RevokeForce is the admin force revoke (rc.6): RevokeArgs carries Force,
	// the operator and the reason. Overrides are applied only by the worker,
	// only to an edge it proves is LeaseGate's (Worker.Revoke).
	RevokeForce = "force"
	// RevokeRetry re-queues a held revocation after an admin cleared the hold;
	// normal guard checks, nothing overridden.
	RevokeRetry = "admin_retry"
)

// liveStates are the River states of a job that is still queued or running.
var liveStates = []rivertype.JobState{rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRunning,
	rivertype.JobStateScheduled, rivertype.JobStateRetryable}

// ProvisionArgs is the provision_grant job (priority 2, unique by grant).
type ProvisionArgs struct {
	GrantID uuid.UUID `json:"grant_id" river:"unique"`
}

// Kind returns the River job kind.
func (ProvisionArgs) Kind() string { return "provision_grant" }

// InsertOpts sets priority 2 and uniqueness by args.
func (ProvisionArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 2, UniqueOpts: river.UniqueOpts{ByArgs: true}}
}

// RevokeArgs is the revoke_grant job (priority 1, River's highest), unique by
// (grant_id, op) so duplicate events dedupe. Op is one of the Revoke* constants.
// Force, Operator and Reason are set only with Op RevokeForce (an admin force
// revoke) and take no part in uniqueness: a second force request while one is
// queued is the same job.
type RevokeArgs struct {
	GrantID  uuid.UUID  `json:"grant_id" river:"unique"`
	Op       string     `json:"op" river:"unique"`
	Force    bool       `json:"force,omitzero"`
	Operator *uuid.UUID `json:"operator_id,omitzero"`
	Reason   string     `json:"reason,omitzero"`
}

// Kind returns the River job kind.
func (RevokeArgs) Kind() string { return "revoke_grant" }

// InsertOpts sets priority 1 and uniqueness by args. Admin recovery jobs
// (force, retry) are unique only while live, so a finished one never blocks
// the next admin action.
func (a RevokeArgs) InsertOpts() river.InsertOpts {
	o := river.InsertOpts{Priority: 1, UniqueOpts: river.UniqueOpts{ByArgs: true}}
	if a.Op == RevokeForce || a.Op == RevokeRetry {
		o.UniqueOpts.ByState = liveStates
	}
	return o
}

// RecoverOperationArgs resumes an in-flight provider operation (readback first).
type RecoverOperationArgs struct {
	OperationID uuid.UUID `json:"operation_id" river:"unique"`
}

// Kind returns the River job kind.
func (RecoverOperationArgs) Kind() string { return "recover_operation" }

// InsertOpts sets priority 1 and uniqueness by args in every state, including
// cancelled and discarded: one operation is recovered at most once while River
// retains the job row (a failed recovery is an operator matter, not a loop).
func (RecoverOperationArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 1, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: rivertype.JobStates()}}
}

// ReconcileArgs is the periodic reconciler tick (spec 8.3 order).
type ReconcileArgs struct{}

// Kind returns the River job kind.
func (ReconcileArgs) Kind() string { return "reconcile" }

// InsertOpts sets priority 1 and uniqueness only while a tick is pending
// (River's default states include completed and would block later ticks).
func (ReconcileArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 1, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: liveStates}}
}

// DiscoverArgs is the periodic discovery tick (discover_scope): it records GitHub
// App installations and enqueues one DiscoverScopeArgs job per approved scope.
type DiscoverArgs struct{}

// Kind returns the River job kind.
func (DiscoverArgs) Kind() string { return "discover_scope" }

// InsertOpts sets priority 3 and uniqueness only while a tick is pending.
func (DiscoverArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 3, UniqueOpts: ReconcileArgs{}.InsertOpts().UniqueOpts}
}

// DiscoverScopeArgs is one approved scope's discovery (discover_one_scope): the
// next chunks of its current pass (ADR-0012), checkpointed, snoozed at the
// discovery budget until the pass completes. Unique by scope while queued or
// running, so a slow scope never piles up and scopes fail independently.
type DiscoverScopeArgs struct {
	ScopeID uuid.UUID `json:"scope_id" river:"unique"`
}

// Kind returns the River job kind.
func (DiscoverScopeArgs) Kind() string { return "discover_one_scope" }

// InsertOpts sets priority 3 and uniqueness by scope only while a job is pending.
func (DiscoverScopeArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 3, UniqueOpts: ReconcileArgs{}.InsertOpts().UniqueOpts}
}

// JanitorArgs is the periodic housekeeping tick (expired idempotency keys).
type JanitorArgs struct{}

// Kind returns the River job kind.
func (JanitorArgs) Kind() string { return "janitor" }

// InsertOpts sets priority 4 and uniqueness only while a tick is pending.
func (JanitorArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Priority: 4, UniqueOpts: ReconcileArgs{}.InsertOpts().UniqueOpts}
}

// NewInsertClient returns the API-side River client: insert-only (InsertTx),
// no queues, no workers, no provider credentials.
func NewInsertClient(pool *pgxpool.Pool) (*river.Client[pgx.Tx], error) {
	return river.NewClient(riverpgxv5.New(pool), &river.Config{})
}
