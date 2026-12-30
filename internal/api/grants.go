package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// visibleGrant loads a grant whose request the principal may see.
func (s *server) visibleGrant(ctx context.Context, p session.Principal, id uuid.UUID) (db.Grant, db.Request, error) {
	g, err := db.New(s.d.Store.Pool).GetGrant(ctx, id)
	if err != nil {
		return db.Grant{}, db.Request{}, found(err)
	}
	req, err := s.visibleRequest(ctx, p, g.RequestID)
	return g, req, err
}

func (s *server) listGrants(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	arg := db.ListGrantsParams{Before: before, Lim: limit}
	if !privileged(p) {
		arg.IdentityID = &p.IdentityID
	}
	q := db.New(s.d.Store.Pool)
	rows, err := q.ListGrants(r.Context(), arg)
	if err != nil {
		return err
	}
	// The grants screen reads this list, so AWS rows carry the residual
	// disclosure too (Codex P2 M3). ponytail: one request read (and, before
	// activation, a review rebuild) per AWS row, bounded by the page limit.
	view := func(g db.Grant) grantView {
		v := viewGrant(g)
		if isAWS(g.Provider) {
			if req, err := q.GetRequest(r.Context(), g.RequestID); err == nil {
				v.ResidualExposure = s.residual(r.Context(), req, g)
			} else {
				v.ResidualExposure = &residualView{Residual: worstResidual}
			}
		}
		return v
	}
	page := newPage(rows, limit, view, func(g db.Grant) uuid.UUID { return g.ID })
	for i := range page.Items {
		if isGitHub(page.Items[i].Provider) {
			deadline, err := q.GitHubInvitationDeadline(r.Context(), page.Items[i].ID)
			if err == nil {
				page.Items[i].InvitationDeadline = &deadline
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
	}
	if err := enrichIdentityEmails(r.Context(), q, nil, page.Items, nil); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, page)
	return nil
}

func (s *server) getGrant(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	g, req, err := s.visibleGrant(ctx, p, id)
	if err != nil {
		return err
	}
	v := viewGrant(g)
	if isAWS(g.Provider) {
		v.ResidualExposure = s.residual(ctx, req, g)
	}
	if isGitHub(g.Provider) {
		deadline, err := db.New(s.d.Store.Pool).GitHubInvitationDeadline(ctx, g.ID)
		if err == nil {
			v.InvitationDeadline = &deadline
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	if p.Has(domain.RoleAdmin) {
		if v.RevokeHeld, _, err = jobs.RevokeHeld(ctx, s.d.Store.Pool, g); err != nil {
			return err
		}
	}
	views := []grantView{v}
	if err := enrichIdentityEmails(ctx, db.New(s.d.Store.Pool), nil, views, nil); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, views[0])
	return nil
}

// residual discloses the STS/propagation exposure left after a verified
// revoke (IAM-005, T-08): from the rebuilt review, else the 12 h worst case.
// Once the grant was active neither the live review nor the snapshot bounds
// issued STS sessions: a role's MaxSessionDuration may have been raised or
// lowered while it was active (Codex P2 M1, polish H), so it is the 12 h STS
// maximum. Only a persisted PROPAGATION bound (the approved, frozen policy
// allows no sts:AssumeRole) is kept. until is revoke_verified_at +
// max_seconds once the revoke is verified.
func (s *server) residual(ctx context.Context, req db.Request, g db.Grant) *residualView {
	res := worstResidual
	if g.ActivatedAt != nil {
		res = activeResidual
		if g.ResidualKind != nil && *g.ResidualKind == iampolicy.ResidualPropagation && g.ResidualMaxSeconds != nil {
			res = iampolicy.Residual{Kind: *g.ResidualKind, MaxSeconds: *g.ResidualMaxSeconds, Note: persistedResidualNote}
		}
	} else if rv, err := s.requestReview(ctx, db.New(s.d.Store.Pool), req); err == nil {
		res = rv.Residual
	}
	v := &residualView{Residual: res}
	if g.RevokeVerifiedAt != nil {
		u := g.RevokeVerifiedAt.Add(time.Duration(res.MaxSeconds) * time.Second).UTC().Format(time.RFC3339)
		v.Until = &u
	}
	return v
}

type revokeBody struct {
	Version int32  `json:"version"`
	Reason  string `json:"reason"`
}

// surrenderGrant lets the requester or beneficiary give up an active or
// expired grant early (FLOW-003 surrender). Pure privilege reduction: no
// policy decision; the worker's owned-revocation guard still runs.
func (s *server) surrenderGrant(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b struct {
		Version int32 `json:"version"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	ctx := r.Context()
	o := newOp(r, p, "grant.surrender", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	g, err := db.New(s.d.Store.Pool).GetGrant(ctx, id)
	if err != nil {
		return found(err)
	}
	req, err := db.New(s.d.Store.Pool).GetRequest(ctx, g.RequestID)
	if err != nil {
		return found(err)
	}
	if req.BeneficiaryID != p.IdentityID && req.RequesterID != p.IdentityID {
		return domain.ErrNotFound
	}
	if err := precheck(g.Version, b.Version, func() error {
		_, err := domain.NextGrant(domain.GrantState(g.State), domain.EventRevoke, domain.ActorUser)
		return err
	}); err != nil {
		return err
	}
	return s.revoke(ctx, w, o, p, domain.ActorUser, g, b.Version, domain.ReasonSurrendered, jobs.RevokeSurrender, nil, nil)
}

// adminRevokeGrant is FLOW-004: an admin early revoke with a reason, allowed
// only by the admin policy and the guard (broker-owned, removable, eligible).
func (s *server) adminRevokeGrant(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b revokeBody
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	ctx := r.Context()
	o := newOp(r, p, "grant.admin_revoke", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	g, err := db.New(s.d.Store.Pool).GetGrant(ctx, id)
	if err != nil {
		return found(err)
	}
	if err := precheck(g.Version, b.Version, func() error {
		_, err := domain.NextGrant(domain.GrantState(g.State), domain.EventRevoke, domain.ActorAdmin)
		return err
	}); err != nil {
		return err
	}
	req, err := db.New(s.d.Store.Pool).GetRequest(ctx, g.RequestID)
	if err != nil {
		return found(err)
	}
	ben, err := s.subject(ctx, req.BeneficiaryID)
	if err != nil {
		return err
	}
	keys, err := s.scopeKeys(ctx, g.Provider, g.EdgeKey)
	if err != nil {
		return err
	}
	var ent policy.Entitlement
	if err := json.Unmarshal(g.Entitlement, &ent); err != nil {
		return err
	}
	d, err := s.d.Authz.Authorize(ctx, p.Actor(), policy.Request{Action: policy.ActionAdminRevoke, Provider: g.Provider,
		ResourceKeys: keys, EdgeKey: g.EdgeKey, Entitlement: ent, Reason: b.Reason, Beneficiary: policy.Principal{GoogleSub: ben}})
	if err != nil {
		return s.denied(ctx, o, p, domain.ActorAdmin, d, err, "grant", g.ID, "grant.admin_revoke")
	}
	early := &postgres.EarlyRevoke{At: s.d.Now(), By: p.IdentityID, Reason: b.Reason}
	return s.revoke(ctx, w, o, p, domain.ActorAdmin, g, b.Version, domain.ReasonAdminRevoked, jobs.RevokeAdminRevoke, early, &d)
}

// revoke moves g to REVOKING and enqueues the revoke job in one transaction.
func (s *server) revoke(ctx context.Context, w http.ResponseWriter, o op, p session.Principal, kind domain.ActorKind, g db.Grant,
	version int32, reason domain.ReasonCode, jobOp string, early *postgres.EarlyRevoke, d *policy.Decision) error {
	return s.commit(ctx, w, o, func(ctx context.Context, tx pgx.Tx, q *db.Queries) (accepted, error) {
		cur, err := q.GetGrantForUpdate(ctx, g.ID)
		if err != nil {
			return accepted{}, err
		}
		e := s.event(o, p, kind, "grant", g.ID, "grant."+jobOp)
		if d != nil {
			rec := d.Record(&p.IdentityID, nil)
			if err := audit.RecordDecision(ctx, q, rec); err != nil {
				return accepted{}, err
			}
			e.DecisionID = &rec.ID
		}
		upd, err := postgres.TransitionGrant(ctx, q, g.ID, version, domain.EventRevoke, kind, postgres.GrantPatch{Reason: &reason, EarlyRevoke: early})
		if err != nil {
			return accepted{}, err
		}
		e.Before, e.After = viewGrant(cur), viewGrant(upd)
		if early != nil {
			e.Reason = early.Reason
		}
		if _, err := audit.Append(ctx, q, e); err != nil {
			return accepted{}, err
		}
		if err := emitGrant(ctx, q, upd); err != nil {
			return accepted{}, err
		}
		if _, err := s.d.Jobs.InsertTx(ctx, tx, jobs.RevokeArgs{GrantID: g.ID, Op: jobOp}, nil); err != nil {
			return accepted{}, err
		}
		return accepted{Status: upd.State, RequestID: &upd.RequestID, GrantID: &upd.ID}, nil
	})
}
