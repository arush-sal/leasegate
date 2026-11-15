package api

import (
	"context"
	"encoding/json/jsontext"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

type driftView struct {
	ID           uuid.UUID      `json:"id"`
	Provider     string         `json:"provider"`
	EdgeKey      string         `json:"edge_key"`
	Kind         string         `json:"kind"`
	Expected     jsontext.Value `json:"expected"`
	Observed     jsontext.Value `json:"observed"`
	First        time.Time      `json:"first_observed_at"`
	Last         time.Time      `json:"last_observed_at"`
	ReviewStatus string         `json:"review_status"`
	Resolution   *string        `json:"resolution,omitempty"`
	ReviewerID   *uuid.UUID     `json:"reviewer_id,omitempty"`
}

func viewDrift(d db.DriftEvent) driftView {
	return driftView{d.ID, d.Provider, d.EdgeKey, d.Kind, jsontext.Value(d.Expected), jsontext.Value(d.Observed), d.FirstObservedAt, d.LastObservedAt, d.ReviewStatus, d.Resolution, d.ReviewerID}
}
func (s *server) listDriftEvents(w http.ResponseWriter, r *http.Request, _ session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	arg := db.ListDriftEventsParams{Lim: limit, Before: before}
	if v := r.URL.Query().Get("provider"); v != "" {
		if !slices.Contains(domain.ProviderKinds, domain.ProviderKind(v)) {
			return badf("unknown provider")
		}
		arg.Provider = &v
	}
	if v := r.URL.Query().Get("review_status"); v != "" {
		if !slices.Contains([]string{"OPEN", "REVIEWED", "RESOLVED"}, v) {
			return badf("unknown review_status")
		}
		arg.ReviewStatus = &v
	}
	rows, err := db.New(s.d.Store.Pool).ListDriftEvents(r.Context(), arg)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, newPage(rows, limit, viewDrift, func(d db.DriftEvent) uuid.UUID { return d.ID }))
	return nil
}
func (s *server) reviewDriftEvent(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b struct {
		Status     string `json:"review_status"`
		Resolution string `json:"resolution"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	if !slices.Contains([]string{"REVIEWED", "RESOLVED"}, b.Status) || blank(b.Resolution) || len(b.Resolution) > 2000 {
		return badf("review_status must be REVIEWED or RESOLVED and resolution required (1-2000 characters)")
	}
	ctx := r.Context()
	o := newOp(r, p, "drift.review", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	// Load for policy outside the transaction; lock and update inside it.
	drift, err := db.New(s.d.Store.Pool).GetDrift(ctx, id)
	if err != nil {
		return found(err)
	}
	c := policy.Configuration{Action: policy.ActionDriftReview, Provider: drift.Provider, TargetKey: drift.EdgeKey, Setting: b.Status, Reason: b.Resolution}
	return s.configure(ctx, w, o, p, c, func(ctx context.Context, q *db.Queries) (accepted, audit.Event, error) {
		cur, err := q.DriftForUpdate(ctx, id)
		if err != nil {
			return accepted{}, audit.Event{}, found(err)
		}
		upd, err := q.ReviewDrift(ctx, db.ReviewDriftParams{ID: id, ReviewStatus: b.Status, Resolution: &b.Resolution, ReviewerID: &p.IdentityID})
		if err != nil {
			return accepted{}, audit.Event{}, err
		}
		// DriftForUpdate serializes this drift event audit chain.
		e := audit.Event{EntityType: "drift_event", EntityID: id, Action: "drift.reviewed", Before: viewDrift(cur), After: viewDrift(upd)}
		return accepted{Status: upd.ReviewStatus, EntityID: &id}, e, nil
	})
}
