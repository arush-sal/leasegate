// Package jobs is LeaseGate's worker and orchestration layer on River OSS
// (ADR-0004): provision_grant, revoke_grant, recover_operation, reconcile,
// discover_scope (tick) and discover_one_scope jobs, the River-independent overdue detector, the outbox
// dispatcher and the dead-letter archive.
//
// Rules every step follows: no transaction is held open across a provider
// call; each state change is TransitionGrant + audit.Append + audit.Emit in
// one short transaction that also takes the per-edge advisory lock; every
// provider mutation is preceded by a guard call in the same function
// (TF-001); provider readback comes first on every retry, so River's
// at-least-once delivery never repeats a mutation (T-25).
package jobs

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// ErrPermanent marks non-retryable provider failures (spec 8.3).
var ErrPermanent = providers.ErrPermanent

// ErrStillPresent is returned (retryable) when the provider reported a
// successful revoke but readback still shows the edge (T-26).
var ErrStillPresent = errors.New("jobs: readback still shows the edge after revoke")

var errNoProvider = errors.New("jobs: no provider registered")

// errPolicyUnavailable is the deny when no provision authorizer is wired.
var errPolicyUnavailable = fmt.Errorf("%w: no provision authorizer configured", policy.ErrPolicyError)

// EntrypointProvision is the OPA decision document recorded for provision
// decisions (W1 adds it to the policy bundle).
const EntrypointProvision = "data.leasegate.provision.decision"

// ActionProvision is the policy action recorded for provision decisions.
const ActionProvision = "provision.preflight"

// Provision is what the worker hands the provision-time policy check. All
// fields are server-derived from stored rows; Snapshot is the guard's view.
type Provision struct {
	GrantID, RequestID, RequesterID, BeneficiaryID uuid.UUID
	Provider                                       domain.ProviderKind
	EdgeKey                                        string
	ResourceKeys                                   []string
	Entitlement                                    domain.Entitlement
	DurationSeconds                                int64
	Emergency                                      bool
	Reason                                         string
	Share                                          bool // reference an exact verified broker-owned assignment; no write (T-05)
	Snapshot                                       guard.Snapshot
	IAM                                            *policy.IAMContext // provider aws: live-rebuilt review (Phase 2, workstream A)
}

// Authorizer is the consumer-side view of W1's
// policy.Authorizer.AuthorizeProvision: it returns the decision to record and
// nil only on allow. A nil Authorizer denies every provision (T-24).
type Authorizer interface {
	AuthorizeProvision(ctx context.Context, p Provision) (audit.DecisionRecord, error)
}

// Options are the worker timings (config.Config.Jobs plus test knobs).
type Options struct {
	Backoff            func(attempt int) time.Duration // default ExpBackoff(5s, 10m)
	Grace              time.Duration                   // overdue = expires_at + Grace
	ReconcileEvery     time.Duration                   // 0 = no periodic reconcile/discover
	JobTimeout         time.Duration                   // River job timeout; also the stale-operation age
	RescueAfter        time.Duration                   // River RescueStuckJobsAfter
	DiscardedRetention time.Duration                   // River DiscardedJobRetentionPeriod
	VerifyTimeout      time.Duration                   // VERIFYING longer than this => VERIFY_TIMEOUT hold
	VerifyPoll         time.Duration                   // snooze between readbacks; default 1s
	InviteTTL          time.Duration                   // invite deadline; default 24h (owner decision 2026-11-29)
	MaxWorkers         int                             // default 10
	DiscoveryBudget    time.Duration                   // a discovery job snoozes once a chunk ends past it; < JobTimeout, default 2/3 of it
	OnDeadLetter       func(*rivertype.JobRow, error)  // optional, after the archive row is written
	// ApprovalReminderEvery is the FLOW-002 reminder interval; default 4h.
	ApprovalReminderEvery time.Duration
}

// Worker holds the orchestration dependencies.
type Worker struct {
	Store      *postgres.Store
	Providers  providers.Registry
	Guard      *guard.Guard           // nil denies every mutation (fail closed)
	Authorizer Authorizer             // nil denies every provision (T-24)
	Metrics    *observability.Metrics // optional
	Log        *slog.Logger           // optional
	Now        func() time.Time       // optional; audit and activation clock
	Options
}

func (w *Worker) now() time.Time {
	if w.Now != nil {
		return w.Now().UTC()
	}
	return time.Now().UTC()
}

func (w *Worker) log() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (w *Worker) backoff(attempt int) time.Duration {
	if w.Backoff == nil {
		return ExpBackoff(5*time.Second, 10*time.Minute)(attempt)
	}
	return w.Backoff(attempt)
}

func (w *Worker) verifyPoll() time.Duration {
	if w.VerifyPoll > 0 {
		return w.VerifyPoll
	}
	return time.Second
}

func (w *Worker) q() *db.Queries { return db.New(w.Store.Pool) }

// ExpBackoff returns base*2^(attempt-1) capped at maxD, with +-20% jitter.
func ExpBackoff(base, maxD time.Duration) func(attempt int) time.Duration {
	return func(attempt int) time.Duration {
		d := maxD
		if attempt >= 1 && attempt < 40 {
			if x := base << (attempt - 1); x > 0 && x < maxD {
				d = x
			}
		}
		return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // G404: non-security backoff jitter
	}
}

// job adapts a Worker method to a River worker with our backoff.
type job[T river.JobArgs] struct {
	river.WorkerDefaults[T]
	w  *Worker
	fn func(context.Context, T) error
}

func (j *job[T]) Work(ctx context.Context, rj *river.Job[T]) error { return j.fn(ctx, rj.Args) }

func (j *job[T]) NextRetry(rj *river.Job[T]) time.Time {
	return time.Now().Add(j.w.backoff(rj.Attempt))
}

// janitorEvery is the housekeeping period. ponytail: fixed; the sweep is a
// seq scan of idempotency_keys, add an expires_at index if that table grows.
const janitorEvery = time.Hour

// NewClient builds the worker-side River client with every job registered and,
// when ReconcileEvery > 0, the periodic reconcile, discover and janitor ticks.
func (w *Worker) NewClient() (*river.Client[pgx.Tx], error) {
	if w.JobTimeout > 0 && w.DiscoveryBudget >= w.JobTimeout {
		return nil, fmt.Errorf("jobs: discovery budget %v must be below the job timeout %v", w.DiscoveryBudget, w.JobTimeout)
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &job[ProvisionArgs]{w: w, fn: func(ctx context.Context, a ProvisionArgs) error {
		return w.Provision(ctx, a.GrantID)
	}})
	river.AddWorker(workers, &job[RevokeArgs]{w: w, fn: func(ctx context.Context, a RevokeArgs) error {
		return w.Revoke(ctx, a.GrantID, a.Op)
	}})
	river.AddWorker(workers, &job[RecoverOperationArgs]{w: w, fn: func(ctx context.Context, a RecoverOperationArgs) error {
		return w.Recover(ctx, a.OperationID)
	}})
	river.AddWorker(workers, &job[ReconcileArgs]{w: w, fn: func(ctx context.Context, _ ReconcileArgs) error {
		_, err := w.Reconcile(ctx, river.ClientFromContext[pgx.Tx](ctx))
		return err
	}})
	river.AddWorker(workers, &job[DiscoverArgs]{w: w, fn: func(ctx context.Context, _ DiscoverArgs) error {
		return w.DiscoverTick(ctx, river.ClientFromContext[pgx.Tx](ctx))
	}})
	river.AddWorker(workers, &job[DiscoverScopeArgs]{w: w, fn: func(ctx context.Context, a DiscoverScopeArgs) error {
		return w.DiscoverScope(ctx, a.ScopeID)
	}})
	river.AddWorker(workers, &job[JanitorArgs]{w: w, fn: func(ctx context.Context, _ JanitorArgs) error {
		_, err := w.SweepIdempotencyKeys(ctx)
		return err
	}})
	river.AddWorker(workers, &job[ApprovalSweepArgs]{w: w, fn: func(ctx context.Context, _ ApprovalSweepArgs) error {
		_, _, err := w.ApprovalSweep(ctx)
		return err
	}})
	maxWorkers := w.MaxWorkers
	if maxWorkers <= 0 {
		maxWorkers = 10
	}
	cfg := &river.Config{
		Workers:                     workers,
		Queues:                      map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: maxWorkers}},
		JobTimeout:                  w.JobTimeout,
		RescueStuckJobsAfter:        w.RescueAfter,
		DiscardedJobRetentionPeriod: w.DiscardedRetention,
		FetchPollInterval:           200 * time.Millisecond,
		ErrorHandler:                DeadLetterHook{Pool: w.Store.Pool, OnDeadLetter: w.OnDeadLetter},
		Logger:                      w.Log,
	}
	if w.ReconcileEvery > 0 {
		// In-memory, leader-elected, not durable: RunOnStart plus the SQL
		// detector cover restarts and stalls (ADR-0004 item 4).
		every := river.PeriodicInterval(w.ReconcileEvery)
		opts := &river.PeriodicJobOpts{RunOnStart: true}
		cfg.PeriodicJobs = []*river.PeriodicJob{
			river.NewPeriodicJob(every, func() (river.JobArgs, *river.InsertOpts) { return ReconcileArgs{}, nil }, opts),
			river.NewPeriodicJob(every, func() (river.JobArgs, *river.InsertOpts) { return DiscoverArgs{}, nil }, opts),
			river.NewPeriodicJob(river.PeriodicInterval(janitorEvery), func() (river.JobArgs, *river.InsertOpts) {
				return JanitorArgs{}, nil
			}, opts),
			river.NewPeriodicJob(river.PeriodicInterval(approvalSweepEvery), func() (river.JobArgs, *river.InsertOpts) {
				return ApprovalSweepArgs{}, nil
			}, opts),
		}
	}
	return river.NewClient(riverpgxv5.New(w.Store.Pool), cfg)
}

// DeadLetterHook is a river.ErrorHandler: when the failing attempt is the last
// one (the job becomes `discarded`) it archives the job to job_dead_letters.
// The reconciler's SQL sweep also archives rescuer-discarded jobs, which never
// reach this hook.
type DeadLetterHook struct {
	Pool         *pgxpool.Pool
	OnDeadLetter func(*rivertype.JobRow, error)
}

// HandleError archives on the final, non-cancelling attempt.
func (h DeadLetterHook) HandleError(ctx context.Context, j *rivertype.JobRow, err error) *river.ErrorHandlerResult {
	var cancel *river.JobCancelError
	if j.Attempt < j.MaxAttempts || errors.As(err, &cancel) {
		return nil
	}
	if h.Pool != nil {
		errs, _ := json.Marshal(append(j.Errors, rivertype.AttemptError{At: time.Now(), Attempt: j.Attempt, Error: err.Error()}))
		_ = db.New(h.Pool).ArchiveDeadLetter(ctx, db.ArchiveDeadLetterParams{RiverJobID: j.ID, Kind: j.Kind,
			Args: j.EncodedArgs, Errors: errs}) // best effort: the reconciler sweep is authoritative
	}
	if h.OnDeadLetter != nil {
		h.OnDeadLetter(j, err)
	}
	return nil
}

// HandlePanic treats a panic as an ordinary error for dead-letter purposes.
func (h DeadLetterHook) HandlePanic(ctx context.Context, j *rivertype.JobRow, v any, _ string) *river.ErrorHandlerResult {
	return h.HandleError(ctx, j, fmt.Errorf("panic: %v", v))
}

// guardReason maps a guard denial to the most severe reason code. Anything
// unrecognised fails closed as OWNERSHIP_UNKNOWN.
func guardReason(err error) domain.ReasonCode {
	switch {
	case errors.Is(err, guard.ErrProtectedTerraform):
		return domain.ReasonProtectedTerraform
	case errors.Is(err, guard.ErrEvidenceStale):
		return domain.ReasonEvidenceStale
	case errors.Is(err, guard.ErrOwnershipUnknown):
		return domain.ReasonOwnershipUnknown
	case errors.Is(err, guard.ErrEdgeExists):
		return domain.ReasonAlreadyHasAccess
	case errors.Is(err, guard.ErrScopeMismatch):
		return domain.ReasonScopeConflict
	case errors.Is(err, guard.ErrAdminRequired):
		return domain.ReasonPolicyDenied
	}
	return domain.ReasonOwnershipUnknown
}

func policyReason(err error) domain.ReasonCode {
	if errors.Is(err, policy.ErrPolicyError) {
		return domain.ReasonPolicyEvaluationError
	}
	return domain.ReasonPolicyDenied
}

// view is what the audit chain digests for a grant before/after a change.
type view struct {
	State   string  `json:"state"`
	Version int32   `json:"version"`
	Reason  *string `json:"reason_code"`
}

func viewOf(g db.Grant) view { return view{g.State, g.Version, g.ReasonCode} }

// move is one audited, emitted grant transition inside the caller's tx. It
// locks the grant row first so audit seq allocation cannot race.
func (w *Worker) move(ctx context.Context, q *db.Queries, id uuid.UUID, version int32, ev domain.Event, by domain.ActorKind,
	origin string, p postgres.GrantPatch, decision *uuid.UUID) (db.Grant, error) {
	cur, err := q.GetGrantForUpdate(ctx, id)
	if err != nil {
		return db.Grant{}, err
	}
	ng, err := postgres.TransitionGrant(ctx, q, id, version, ev, by, p)
	if err != nil {
		return db.Grant{}, err
	}
	reason := ""
	if ng.ReasonCode != nil {
		reason = *ng.ReasonCode
	}
	if _, err := audit.Append(ctx, q, audit.Event{EntityType: "grant", EntityID: id, Action: "grant." + string(ev),
		ActorKind: by, Origin: origin, Before: viewOf(cur), After: viewOf(ng), DecisionID: decision,
		CorrelationID: id.String(), Reason: reason, OccurredAt: w.now()}); err != nil {
		return db.Grant{}, err
	}
	_, err = audit.Emit(ctx, q, audit.Message{Topic: audit.TopicGrantStateChanged, Key: id.String(),
		Payload: map[string]any{"grant_id": id, "from": cur.State, "to": ng.State, "reason": reason}})
	return ng, err
}

func reasonPtr(r domain.ReasonCode) *domain.ReasonCode { return &r }

// hold records reason without a state change, emits an alert on topic and
// cancels the job: it needs a human, not an endless retry loop. The state
// stays detector-visible.
func (w *Worker) hold(ctx context.Context, id uuid.UUID, reason domain.ReasonCode, topic string, cause error) error {
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		return w.setReason(ctx, q, id, reason, topic, cause)
	})
	if err != nil {
		return err
	}
	w.log().Warn("grant held", "grant_id", id, "reason", reason, "error", cause)
	return river.JobCancel(fmt.Errorf("%s: %w", reason, cause))
}

func (w *Worker) setReason(ctx context.Context, q *db.Queries, id uuid.UUID, reason domain.ReasonCode, topic string, cause error) error {
	cur, err := q.GetGrantForUpdate(ctx, id)
	if err != nil {
		return err
	}
	r := string(reason)
	ng, err := q.SetGrantReason(ctx, db.SetGrantReasonParams{ReasonCode: &r, ID: id, Version: cur.Version})
	if err != nil {
		return err
	}
	if _, err := audit.Append(ctx, q, audit.Event{EntityType: "grant", EntityID: id, Action: "grant.hold",
		ActorKind: domain.ActorWorker, Origin: audit.OriginWorker, Before: viewOf(cur), After: viewOf(ng),
		CorrelationID: id.String(), Reason: r, OccurredAt: w.now()}); err != nil {
		return err
	}
	_, err = audit.Emit(ctx, q, audit.Message{Topic: topic, Key: id.String(),
		Payload: map[string]any{"grant_id": id, "state": ng.State, "reason": r, "error": cause.Error()}})
	return err
}

// target resolves the provider and the canonical target of a grant. Resource
// keys are the server-side canonical parents, never caller input (T-31).
func (w *Worker) target(ctx context.Context, q *db.Queries, g db.Grant) (providers.Provider, providers.Target, db.Request, domain.Entitlement, error) {
	var ent domain.Entitlement
	req, err := q.GetRequest(ctx, g.RequestID)
	if err != nil {
		return nil, providers.Target{}, req, ent, err
	}
	if err := json.Unmarshal(g.Entitlement, &ent); err != nil {
		return nil, providers.Target{}, req, ent, err
	}
	parents, err := q.EdgeParents(ctx, g.EdgeKey)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, providers.Target{}, req, ent, err
	}
	t := providers.Target{Provider: domain.ProviderKind(g.Provider), EdgeKey: g.EdgeKey, ResourceKeys: parents,
		PrincipalID: req.BeneficiaryID.String()}
	switch t.Provider {
	case domain.ProviderAWS:
		err = awsTarget(ctx, q, req, &t)
	case domain.ProviderEKS:
		err = eksTarget(ctx, q, req, &t)
	case domain.ProviderGitHub:
		err = githubTarget(ctx, q, req, &t)
	}
	if err != nil {
		return nil, t, req, ent, err
	}
	p := w.Providers[t.Provider]
	if p == nil {
		return nil, t, req, ent, fmt.Errorf("%w: %s", errNoProvider, g.Provider)
	}
	return p, t, req, ent, nil
}

// operation builds the provider Operation for a stored op row (zero row: a
// readback-only operation with no stored identity).
func (w *Worker) operation(op db.ProviderOperation, kind providers.OpKind, t providers.Target, ent domain.Entitlement, g db.Grant) providers.Operation {
	o := providers.Operation{ID: op.ID, Kind: kind, Target: t, Entitlement: ent, ApprovedDiffHash: g.ApprovedDiffHash,
		PrincipalID: t.PrincipalID, Origin: audit.OriginWorker, Timeout: w.JobTimeout,
		RetryClass: providers.RetryTransient, CorrelationID: g.ID.String()}
	if op.ExpectedPreHash != nil {
		o.Precondition.Hash = *op.ExpectedPreHash
	}
	return o
}

// claim leases op to this step (CAS on the row's lease) so a job and
// stale-operation recovery never act on one operation at the same time; the
// loser snoozes. It returns the fresh row and the release to defer. The lease
// lapses on its own (JobTimeout) if this process dies holding it.
//
// The caller read g before claiming: the previous holder may have moved g on
// and released the lease in between. g is re-read under the lease and any
// state/version change is a concurrent-change error, so a stale step never
// calls the provider (a second write, or our own edge held as ambiguous).
func (w *Worker) claim(ctx context.Context, g db.Grant, op db.ProviderOperation) (db.ProviderOperation, func(), error) {
	owner := uuid.NewString()
	lease := w.JobTimeout
	if lease <= 0 {
		lease = time.Minute
	}
	c, err := w.q().ClaimOperation(ctx, db.ClaimOperationParams{ID: op.ID, Owner: &owner, LeaseSeconds: lease.Seconds()})
	switch {
	case noRows(err):
		return op, func() {}, river.JobSnooze(w.verifyPoll())
	case err != nil:
		return op, func() {}, err
	}
	release := func() {
		// Best effort: an unreleased lease only delays the next actor until it lapses.
		_ = w.q().ReleaseOperation(context.WithoutCancel(ctx), db.ReleaseOperationParams{ID: op.ID, Owner: &owner})
	}
	cur, err := w.q().GetGrant(ctx, g.ID)
	if err == nil && (cur.State != g.State || cur.Version != g.Version) {
		err = fmt.Errorf("jobs: grant %s moved to %s v%d before its operation was claimed: %w", g.ID, cur.State, cur.Version,
			domain.ErrConcurrentStateChanged)
	}
	if err != nil {
		release()
		return c, func() {}, err
	}
	return c, release, nil
}

func jsonb(v any) []byte {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return []byte(`{}`)
	}
	return b
}

func ptr[T any](v T) *T { return &v }

func noRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// missing cancels a job whose grant or operation row no longer exists.
func missing(err error) error {
	if noRows(err) {
		return river.JobCancel(fmt.Errorf("%w: %w", domain.ErrNotFound, err))
	}
	return err
}
