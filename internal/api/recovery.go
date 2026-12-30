package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Admin recovery (rc.6): force revoke, held-revoke retry, end-all and
// re-enable. Each is admin only, CSRF + Idempotency-Key like every write,
// needs a reason, is decided on the configuration policy entrypoint and
// commits its change, decision record, audit and River job in one
// transaction. None writes to a provider: a force revoke is queued for the
// worker, which proves the edge is LeaseGate's before removing anything.

const (
	outcomeQueued        = "queued"
	outcomeAlreadyQueued = "already_queued"
	outcomeUnchanged     = "unchanged"
)

// endAllCounts is what one end-all did (Accepted.counts).
type endAllCounts struct {
	SessionsRevoked    int `json:"sessions_revoked"`
	RequestsCancelled  int `json:"requests_cancelled"`
	GrantsCancelled    int `json:"grants_cancelled"`
	GrantsForceRevoked int `json:"grants_force_revoked"`
	GrantsRefused      int `json:"grants_refused"`
}

// errForceState refuses a force revoke on a state with nothing to force.
var errForceState = errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged,
	"force revoke applies only to provisioning, invited, verifying, active, expired or revoking grants")

// errNotOwned refuses a force revoke of an edge LeaseGate never owned.
var errNotOwned = errf(http.StatusConflict, domain.ErrCodeRevokeUnsafe,
	"the present edge has no LeaseGate ownership record; nothing was changed")

func reasonBody(r *http.Request) (string, []byte, error) {
	var b struct {
		Reason string `json:"reason"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return "", nil, err
	}
	if blank(b.Reason) || len(b.Reason) > 2000 {
		return "", nil, badf("reason required (at most 2000 characters)")
	}
	return b.Reason, raw, nil
}

// adminTx authorizes c (a denial is recorded on the actor's chain) and commits
// fn with the decision record in one transaction; fn gets the transaction for
// River inserts and the decision id for its audit events.
func (s *server) adminTx(ctx context.Context, w http.ResponseWriter, o op, p session.Principal, c policy.Configuration,
	fn func(ctx context.Context, tx pgx.Tx, q *db.Queries, decision uuid.UUID) (accepted, error)) error {
	d, err := s.d.Authz.AuthorizeConfiguration(ctx, p.Actor(), c)
	if err != nil {
		return s.denied(ctx, o, p, domain.ActorAdmin, d, err, "identity", p.IdentityID, o.typ)
	}
	return s.commit(ctx, w, o, func(ctx context.Context, tx pgx.Tx, q *db.Queries) (accepted, error) {
		rec := d.Record(&p.IdentityID, nil)
		if err := audit.RecordDecision(ctx, q, rec); err != nil {
			return accepted{}, err
		}
		return fn(ctx, tx, q, rec.ID)
	})
}

// forceRefusal is why g cannot be force revoked (nil: it can be queued).
// PLANNED/PREFLIGHT/BLOCKED have nothing written (cancel them instead) and
// terminal states nothing left. An edge recorded OBSERVED with no reference
// from g is not LeaseGate's, unless g still has its own pending invitation to
// withdraw (the worker withdraws it, then refuses the edge).
func forceRefusal(ctx context.Context, q *db.Queries, g db.Grant) error {
	switch domain.GrantState(g.State) {
	case domain.GrantProvisioning:
		if g.ReasonCode != nil && (jobs.HoldReason(*g.ReasonCode) || *g.ReasonCode == string(domain.ReasonVerifyTimeout)) {
			return errNotOwned // held before any write was proven ours
		}
	case domain.GrantInvited, domain.GrantVerifying, domain.GrantActive, domain.GrantExpired, domain.GrantRevoking,
		domain.GrantVerifyRevoke, domain.GrantRevokeOverdue:
	default:
		return errForceState
	}
	a, err := q.GrantAssignment(ctx, g.ID)
	switch {
	case err == nil && !a.BrokerCreated:
		return errNotOwned
	case err == nil:
		return nil
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	edge, err := q.GuardEdge(ctx, g.EdgeKey)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		return err
	case edge.BrokerCreated:
		return nil
	}
	inv, err := q.GrantInvite(ctx, g.ID)
	if err == nil && (inv.State == "PENDING" || inv.State == "EXPIRED") && inv.CancelledAt == nil {
		return nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return errNotOwned
}

// forceRevokeTx queues a force revoke of g, locked by the caller, in tx:
// ACTIVE and EXPIRED move to REVOKING as an early admin revoke, and the force
// job (unique while live) carries the operator and reason. It returns the
// grant after the change and the outcome; the caller checked forceRefusal.
func (s *server) forceRevokeTx(ctx context.Context, tx pgx.Tx, q *db.Queries, o op, p session.Principal, g db.Grant,
	reason string, decision uuid.UUID) (db.Grant, string, error) {
	upd := g
	if st := domain.GrantState(g.State); st == domain.GrantActive || st == domain.GrantExpired {
		r := domain.ReasonAdminRevoked
		patch := postgres.GrantPatch{Reason: &r}
		if g.EarlyRevokedAt == nil {
			patch.EarlyRevoke = &postgres.EarlyRevoke{At: s.d.Now(), By: p.IdentityID, Reason: reason}
		}
		var err error
		if upd, err = postgres.TransitionGrant(ctx, q, g.ID, g.Version, domain.EventRevoke, domain.ActorAdmin, patch); err != nil {
			return g, "", err
		}
		if err := emitGrant(ctx, q, upd); err != nil {
			return g, "", err
		}
	}
	operator := p.IdentityID
	res, err := s.d.Jobs.InsertTx(ctx, tx, jobs.RevokeArgs{GrantID: g.ID, Op: jobs.RevokeForce, Force: true, Operator: &operator,
		Reason: reason}, nil)
	if err != nil {
		return g, "", err
	}
	outcome := outcomeQueued
	if res.UniqueSkippedAsDuplicate {
		outcome = outcomeAlreadyQueued
	}
	e := s.event(o, p, domain.ActorAdmin, "grant", g.ID, "grant.force_revoke.requested")
	e.Before, e.Reason, e.DecisionID = viewGrant(g), reason, &decision
	e.After = map[string]any{"grant": viewGrant(upd), "prior_state": g.State, "prior_reason": g.ReasonCode,
		"operator_id": p.IdentityID, "outcome": outcome}
	_, err = audit.Append(ctx, q, e)
	return upd, outcome, err
}

// auditForceRefused records a refused force revoke on g's chain (g locked by
// the caller); the grant is not changed.
func (s *server) auditForceRefused(ctx context.Context, q *db.Queries, o op, p session.Principal, g db.Grant, reason string,
	decision *uuid.UUID) error {
	e := s.event(o, p, domain.ActorAdmin, "grant", g.ID, "grant.force_revoke.refused")
	e.Before, e.Reason, e.DecisionID = viewGrant(g), reason, decision
	e.After = map[string]any{"code": jobs.RefusedNotOwned, "prior_state": g.State, "prior_reason": g.ReasonCode,
		"operator_id": p.IdentityID}
	_, err := audit.Append(ctx, q, e)
	return err
}

// forceRevokeGrant is POST /admin/grants/{id}/force-revoke.
func (s *server) forceRevokeGrant(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	reason, raw, err := reasonBody(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	o := newOp(r, p, "grant.force_revoke", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	q := db.New(s.d.Store.Pool)
	g, err := q.GetGrant(ctx, id)
	if err != nil {
		return found(err)
	}
	if err := forceRefusal(ctx, q, g); err != nil {
		if errors.Is(err, errNotOwned) {
			if aerr := s.d.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
				locked, err := q.GetGrantForUpdate(ctx, id)
				if err != nil {
					return err
				}
				return s.auditForceRefused(ctx, q, o, p, locked, reason, nil)
			}); aerr != nil {
				s.d.Logger.ErrorContext(ctx, "api: record force refusal", "error", aerr)
			}
		}
		return err
	}
	c := policy.Configuration{Action: policy.ActionGrantForceRevoke, Provider: g.Provider, TargetKey: g.EdgeKey,
		Setting: "force_revoke", Reason: reason}
	return s.adminTx(ctx, w, o, p, c, func(ctx context.Context, tx pgx.Tx, q *db.Queries, decision uuid.UUID) (accepted, error) {
		cur, err := q.GetGrantForUpdate(ctx, id)
		if err != nil {
			return accepted{}, found(err)
		}
		if err := forceRefusal(ctx, q, cur); err != nil { // re-checked under the row lock
			return accepted{}, err
		}
		upd, outcome, err := s.forceRevokeTx(ctx, tx, q, o, p, cur, reason, decision)
		if err != nil {
			return accepted{}, err
		}
		return accepted{Status: upd.State, RequestID: &upd.RequestID, GrantID: &upd.ID, Outcome: outcome}, nil
	})
}

// retryRevokeGrant is POST /admin/grants/{id}/retry-revoke: a held revocation
// (jobs.RevokeHeld, or REVOKE_OVERDUE with no revoke job queued) gets its hold
// reason cleared and a new revoke job with the normal guard checks. A revoke
// job already queued or running makes it a no-op; River's own retry and this
// job serialize on the worker's operation claim.
func (s *server) retryRevokeGrant(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	reason, raw, err := reasonBody(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	o := newOp(r, p, "grant.retry_revoke", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	g, err := db.New(s.d.Store.Pool).GetGrant(ctx, id)
	if err != nil {
		return found(err)
	}
	if err := retryable(ctx, s.d.Store.Pool, g); err != nil {
		return err
	}
	c := policy.Configuration{Action: policy.ActionGrantRetryRevoke, Provider: g.Provider, TargetKey: g.EdgeKey,
		Setting: "retry_revoke", Reason: reason}
	return s.adminTx(ctx, w, o, p, c, func(ctx context.Context, tx pgx.Tx, q *db.Queries, decision uuid.UUID) (accepted, error) {
		cur, err := q.GetGrantForUpdate(ctx, id)
		if err != nil {
			return accepted{}, found(err)
		}
		if err := retryable(ctx, tx, cur); err != nil {
			return accepted{}, err
		}
		_, live, err := jobs.RevokeHeld(ctx, tx, cur)
		if err != nil {
			return accepted{}, err
		}
		upd, outcome := cur, outcomeAlreadyQueued
		if !live {
			if cur.ReasonCode != nil && jobs.HoldReason(*cur.ReasonCode) {
				if upd, err = q.SetGrantReason(ctx, db.SetGrantReasonParams{ReasonCode: nil, ID: id, Version: cur.Version}); err != nil {
					return accepted{}, err
				}
			}
			res, err := s.d.Jobs.InsertTx(ctx, tx, jobs.RevokeArgs{GrantID: id, Op: jobs.RevokeRetry}, nil)
			if err != nil {
				return accepted{}, err
			}
			if outcome = outcomeQueued; res.UniqueSkippedAsDuplicate {
				outcome = outcomeAlreadyQueued
			}
		}
		e := s.event(o, p, domain.ActorAdmin, "grant", id, "grant.retry_revoke")
		e.Before, e.Reason, e.DecisionID = viewGrant(cur), reason, &decision
		e.After = map[string]any{"grant": viewGrant(upd), "prior_state": cur.State, "prior_reason": cur.ReasonCode,
			"operator_id": p.IdentityID, "outcome": outcome}
		if _, err := audit.Append(ctx, q, e); err != nil {
			return accepted{}, err
		}
		return accepted{Status: upd.State, RequestID: &upd.RequestID, GrantID: &upd.ID, Outcome: outcome}, nil
	})
}

// retryable refuses a retry unless g's revocation is held, REVOKE_OVERDUE, or
// already has a revoke job queued or running (then the retry is a no-op).
func retryable(ctx context.Context, q db.DBTX, g db.Grant) error {
	held, live, err := jobs.RevokeHeld(ctx, q, g)
	switch {
	case err != nil:
		return err
	case held || live || g.State == string(domain.GrantRevokeOverdue):
		return nil
	}
	return errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "the grant's revocation is not held")
}

type endAllPreview struct {
	IdentityID      uuid.UUID `json:"identity_id"`
	Status          string    `json:"status"`
	Self            bool      `json:"self"`
	ActiveGrants    int       `json:"active_grants"`
	InFlightGrants  int       `json:"in_flight_grants"`
	RevokingGrants  int       `json:"revoking_grants"`
	PendingRequests int       `json:"pending_requests"`
	LiveSessions    int64     `json:"live_sessions"`
}

// previewEndAll is GET /admin/identities/{id}/end-all.
func (s *server) previewEndAll(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx, q := r.Context(), db.New(s.d.Store.Pool)
	ident, err := q.GetIdentity(ctx, id)
	if err != nil {
		return found(err)
	}
	v := endAllPreview{IdentityID: id, Status: ident.Status, Self: id == p.IdentityID}
	grants, err := q.IdentityOpenGrants(ctx, id)
	if err != nil {
		return err
	}
	for _, g := range grants {
		switch domain.GrantState(g.State) {
		case domain.GrantActive:
			v.ActiveGrants++
		case domain.GrantExpired, domain.GrantRevoking, domain.GrantVerifyRevoke, domain.GrantRevokeOverdue:
			v.RevokingGrants++
		default:
			v.InFlightGrants++
		}
	}
	reqs, err := q.IdentityPendingRequests(ctx, id)
	if err != nil {
		return err
	}
	v.PendingRequests = len(reqs)
	if v.LiveSessions, err = q.CountLiveSessions(ctx, db.CountLiveSessionsParams{IdentityID: id, Now: s.d.Now()}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, v)
	return nil
}

// endAll is POST /admin/identities/{id}/end-all: disable the identity, revoke
// its sessions, cancel its pending requests and not-yet-provisioning grants,
// force revoke every other grant it holds, in one transaction with one
// identity.end_all event (with the counts) and one event per item. Refused on
// the caller's own identity.
func (s *server) endAll(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	reason, raw, err := reasonBody(r)
	if err != nil {
		return err
	}
	if id == p.IdentityID {
		return badf("an admin cannot end all access for their own identity")
	}
	ctx := r.Context()
	o := newOp(r, p, "identity.end_all", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	if _, err := db.New(s.d.Store.Pool).GetIdentity(ctx, id); err != nil {
		return found(err)
	}
	c := policy.Configuration{Action: policy.ActionIdentityEndAll, Provider: "leasegate", TargetKey: "identity/" + id.String(),
		Setting: "disabled", Reason: reason}
	return s.adminTx(ctx, w, o, p, c, func(ctx context.Context, tx pgx.Tx, q *db.Queries, decision uuid.UUID) (accepted, error) {
		cur, err := q.GetIdentityForUpdate(ctx, id) // also serializes the identity's audit chain
		if err != nil {
			return accepted{}, found(err)
		}
		now := s.d.Now()
		upd, err := q.DisableIdentity(ctx, db.DisableIdentityParams{ID: id, Now: now, DisabledBy: p.IdentityID, Reason: reason})
		if err != nil {
			return accepted{}, err
		}
		var n endAllCounts
		if n.SessionsRevoked, err = s.endSessions(ctx, q, o, p, id, now, decision); err != nil {
			return accepted{}, err
		}
		if n.RequestsCancelled, err = s.endRequests(ctx, q, o, p, id, reason, decision); err != nil {
			return accepted{}, err
		}
		if err := s.endGrants(ctx, tx, q, o, p, id, reason, decision, &n); err != nil {
			return accepted{}, err
		}
		e := s.event(o, p, domain.ActorAdmin, "identity", id, "identity.end_all")
		e.Before, e.Reason, e.DecisionID = viewIdentity(cur), reason, &decision
		e.After = map[string]any{"identity": viewIdentity(upd), "counts": n, "prior_status": cur.Status}
		if _, err := audit.Append(ctx, q, e); err != nil {
			return accepted{}, err
		}
		outcome := outcomeQueued
		if cur.Status == "disabled" {
			outcome = outcomeUnchanged
		}
		return accepted{Status: upd.Status, EntityID: &id, Outcome: outcome, Counts: &n}, nil
	})
}

// endSessions revokes every unrevoked session of id, one session.revoked
// event each on the identity's chain (locked by the caller).
func (s *server) endSessions(ctx context.Context, q *db.Queries, o op, p session.Principal, id uuid.UUID, now time.Time,
	decision uuid.UUID) (int, error) {
	ids, err := q.RevokeIdentitySessions(ctx, db.RevokeIdentitySessionsParams{IdentityID: id, Now: now})
	if err != nil {
		return 0, err
	}
	for _, sid := range ids {
		e := s.event(o, p, domain.ActorAdmin, "identity", id, "session.revoked")
		e.After, e.DecisionID = map[string]any{"session_id": sid, "cause": "identity.end_all"}, &decision
		if _, err := audit.Append(ctx, q, e); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// endRequests cancels every PENDING_APPROVAL request id made or would benefit
// from. One approved meanwhile (re-checked under its lock) is left alone: its
// grant, if id's, is ended by endGrants; another beneficiary's stays theirs.
func (s *server) endRequests(ctx context.Context, q *db.Queries, o op, p session.Principal, id uuid.UUID, reason string,
	decision uuid.UUID) (int, error) {
	reqs, err := q.IdentityPendingRequests(ctx, id)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, req := range reqs {
		cur, err := q.GetRequestForUpdate(ctx, req.ID)
		if err != nil {
			return 0, err
		}
		if cur.Status != string(domain.RequestPendingApproval) {
			continue
		}
		if err := s.cancelRequestTx(ctx, q, o, p, cur, reason, decision); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

// cancelRequestTx cancels one request (locked by the caller) as the admin,
// with its audit and notification.
func (s *server) cancelRequestTx(ctx context.Context, q *db.Queries, o op, p session.Principal, cur db.Request, reason string,
	decision uuid.UUID) error {
	id := cur.ID
	upd, err := postgres.TransitionRequest(ctx, q, id, cur.Version, domain.EventCancel, domain.ActorAdmin,
		postgres.RequestPatch{StatusReason: &reason})
	if err != nil {
		return err
	}
	e := s.event(o, p, domain.ActorAdmin, "request", id, "request.cancelled")
	e.Before, e.After, e.Reason, e.DecisionID = viewRequest(cur), viewRequest(upd), reason, &decision
	if _, err := audit.Append(ctx, q, e); err != nil {
		return err
	}
	_, err = audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRequestDecided, Key: id.String(),
		Payload: map[string]any{"request_id": id, "status": upd.Status}})
	return err
}

// endGrants ends every non-terminal grant id is the beneficiary of: nothing
// written yet (PLANNED, PREFLIGHT, BLOCKED) is cancelled with its approved
// request; everything else is force revoked, or refused when its edge is not
// LeaseGate's (audited, untouched).
func (s *server) endGrants(ctx context.Context, tx pgx.Tx, q *db.Queries, o op, p session.Principal, id uuid.UUID, reason string,
	decision uuid.UUID, n *endAllCounts) error {
	grants, err := q.IdentityOpenGrants(ctx, id)
	if err != nil {
		return err
	}
	for _, g := range grants {
		// Request before grant, the order request cancellation takes (no deadlock).
		req, err := q.GetRequestForUpdate(ctx, g.RequestID)
		if err != nil {
			return err
		}
		cur, err := q.GetGrantForUpdate(ctx, g.ID)
		if err != nil {
			return err
		}
		switch st := domain.GrantState(cur.State); {
		case st.Terminal():
			continue
		case st == domain.GrantPlanned || st == domain.GrantPreflight || st == domain.GrantBlocked:
			if err := s.cancelGrantTx(ctx, q, o, p, cur, req, reason, decision); err != nil {
				return err
			}
			n.GrantsCancelled++
			continue
		}
		if err := forceRefusal(ctx, q, cur); err != nil {
			if !errors.Is(err, errNotOwned) {
				return err
			}
			if err := s.auditForceRefused(ctx, q, o, p, cur, reason, &decision); err != nil {
				return err
			}
			n.GrantsRefused++
			continue
		}
		if _, _, err := s.forceRevokeTx(ctx, tx, q, o, p, cur, reason, decision); err != nil {
			return err
		}
		n.GrantsForceRevoked++
	}
	return nil
}

// cancelGrantTx cancels a grant nothing was written for, and its request
// when that is still APPROVED (both locked by the caller, request first).
func (s *server) cancelGrantTx(ctx context.Context, q *db.Queries, o op, p session.Principal, g db.Grant, req db.Request, reason string,
	decision uuid.UUID) error {
	r := domain.ReasonAdminRevoked
	upd, err := postgres.TransitionGrant(ctx, q, g.ID, g.Version, domain.EventCancel, domain.ActorAdmin, postgres.GrantPatch{Reason: &r})
	if err != nil {
		return err
	}
	e := s.event(o, p, domain.ActorAdmin, "grant", g.ID, "grant.cancel")
	e.Before, e.After, e.Reason, e.DecisionID = viewGrant(g), viewGrant(upd), reason, &decision
	if _, err := audit.Append(ctx, q, e); err != nil {
		return err
	}
	if err := emitGrant(ctx, q, upd); err != nil {
		return err
	}
	if req.Status != string(domain.RequestApproved) {
		return nil
	}
	return s.cancelRequestTx(ctx, q, o, p, req, reason, decision)
}

// enableIdentity is POST /admin/identities/{id}/enable: re-enable a disabled
// identity. What end-all ended stays ended.
func (s *server) enableIdentity(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	reason, raw, err := reasonBody(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	o := newOp(r, p, "identity.enable", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	if _, err := db.New(s.d.Store.Pool).GetIdentity(ctx, id); err != nil {
		return found(err)
	}
	c := policy.Configuration{Action: policy.ActionIdentityEnable, Provider: "leasegate", TargetKey: "identity/" + id.String(),
		Setting: "active", Reason: reason}
	return s.configure(ctx, w, o, p, c, func(ctx context.Context, q *db.Queries) (accepted, audit.Event, error) {
		cur, err := q.GetIdentityForUpdate(ctx, id)
		if err != nil {
			return accepted{}, audit.Event{}, found(err)
		}
		upd, outcome := cur, outcomeUnchanged
		if cur.Status != "active" {
			if upd, err = q.EnableIdentity(ctx, id); err != nil {
				return accepted{}, audit.Event{}, err
			}
			outcome = ""
		}
		e := audit.Event{EntityType: "identity", EntityID: id, Action: "identity.enabled", Before: viewIdentity(cur), After: viewIdentity(upd)}
		return accepted{Status: upd.Status, EntityID: &id, Outcome: outcome}, e, nil
	})
}
