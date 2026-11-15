//go:build integration

// Package lifecycle is the API + worker parity test: request -> approve ->
// ACTIVE -> expire -> REVOKED over HTTP and River, audit chains verified. It
// runs under both the default and embedded_ui build tags (make
// test-integration). The API side is a minimal stand-in for W1's
// internal/api that follows the same one-transaction rule (state + audit +
// outbox + InsertTx); W1 swaps in the real router when it merges.
package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/internal/webui"
)

type api struct {
	e   *jobstest.Env
	ins *river.Client[pgx.Tx]
}

func (a *api) routes() http.Handler {
	ui, _ := webui.FS()
	mux := http.NewServeMux()
	mux.Handle("/", httpserver.New(httpserver.Config{Version: "test", UIMode: webui.Mode, UI: ui}))
	mux.HandleFunc("POST /api/v1/requests", a.create)
	mux.HandleFunc("POST /api/v1/requests/{id}/approve", a.approve)
	return mux
}

func fail(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

func (a *api) create(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EdgeKey         string `json:"edge_key"`
		DurationSeconds int64  `json:"duration_seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ent, _ := json.Marshal(jobstest.Entitlement)
	scope := domain.Scope{Provider: domain.ProviderMock, EdgeKey: body.EdgeKey, Entitlement: jobstest.Entitlement, BeneficiaryID: a.e.User}
	var id uuid.UUID
	err := a.e.Store.InTx(r.Context(), func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		req, err := q.InsertRequest(ctx, db.InsertRequestParams{RequesterID: a.e.User, BeneficiaryID: a.e.User, SourceChannel: "web",
			Provider: "mock", EdgeKey: body.EdgeKey, Entitlement: ent, ScopeHash: domain.ApprovedDiffHash(scope, 0),
			DurationSeconds: body.DurationSeconds, Reason: "lifecycle", Status: string(domain.RequestPendingApproval),
			RequiredApprovers: []string{"user:admin@example.com"}})
		if err != nil {
			return err
		}
		id = req.ID
		if _, err := audit.Append(ctx, q, audit.Event{EntityType: "request", EntityID: id, Action: "request.create",
			ActorID: &a.e.User, ActorKind: domain.ActorUser, Origin: audit.OriginAPI, After: map[string]string{"status": req.Status},
			OccurredAt: time.Now()}); err != nil {
			return err
		}
		_, err = audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRequestDecided, Key: id.String(), Payload: map[string]string{"status": req.Status}})
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"id": id.String()})
}

func (a *api) approve(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var gid uuid.UUID
	err = a.e.Store.InTx(r.Context(), func(ctx context.Context, tx pgx.Tx, q *db.Queries) error {
		req, err := q.GetRequestForUpdate(ctx, id)
		if err != nil {
			return err
		}
		nr, err := postgres.TransitionRequest(ctx, q, id, req.Version, domain.EventApprove, domain.ActorUser, postgres.RequestPatch{})
		if err != nil {
			return err
		}
		var ent domain.Entitlement
		if err := json.Unmarshal(req.Entitlement, &ent); err != nil {
			return err
		}
		scope := domain.Scope{Provider: domain.ProviderMock, EdgeKey: req.EdgeKey, Entitlement: ent, BeneficiaryID: req.BeneficiaryID}
		g, err := q.InsertGrant(ctx, db.InsertGrantParams{RequestID: id, Provider: req.Provider, EdgeKey: req.EdgeKey,
			Entitlement: req.Entitlement, ApprovedDurationSeconds: req.DurationSeconds,
			ApprovedDiffHash: domain.ApprovedDiffHash(scope, req.DurationSeconds)})
		if err != nil {
			return err
		}
		gid = g.ID
		if _, err := audit.Append(ctx, q, audit.Event{EntityType: "request", EntityID: id, Action: "request.approve",
			ActorID: &a.e.Admin, ActorKind: domain.ActorUser, Origin: audit.OriginAPI, Before: map[string]string{"status": req.Status},
			After: map[string]string{"status": nr.Status, "grant_id": g.ID.String()}, OccurredAt: time.Now()}); err != nil {
			return err
		}
		if _, err := audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRequestDecided, Key: id.String(), Payload: map[string]string{"status": nr.Status}}); err != nil {
			return err
		}
		_, err = a.ins.InsertTx(ctx, tx, jobs.ProvisionArgs{GrantID: g.ID}, nil)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"grant_id": gid.String()})
}

func post(t *testing.T, url, body string) map[string]string {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body)) //nolint:noctx,gosec // test client, local URL
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]string
	if resp.StatusCode != http.StatusAccepted || json.NewDecoder(resp.Body).Decode(&out) != nil {
		t.Fatalf("POST %s: %s", url, resp.Status)
	}
	return out
}

func TestRequestApproveActiveExpireRevoked(t *testing.T) {
	e := jobstest.New(t, "")
	ins, err := jobs.NewInsertClient(e.Pool)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&api{e: e, ins: ins}).routes())
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/api/v1/version") //nolint:noctx // test client
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ UI string }
	_ = json.NewDecoder(resp.Body).Decode(&v)
	_ = resp.Body.Close()
	if v.UI != webui.Mode {
		t.Fatalf("ui mode %q, want %q", v.UI, webui.Mode)
	}

	o := jobstest.Fast
	o.ReconcileEvery = 500 * time.Millisecond
	jobstest.Start(t, e.Worker(o))

	edge := e.ManageableEdge("lifecycle")
	reqID := uuid.MustParse(post(t, srv.URL+"/api/v1/requests", fmt.Sprintf(`{"edge_key":%q,"duration_seconds":2}`, edge))["id"])
	gid := uuid.MustParse(post(t, srv.URL+"/api/v1/requests/"+reqID.String()+"/approve", `{}`)["grant_id"])
	e.WaitState(gid, domain.GrantActive, 20*time.Second)
	e.WaitState(gid, domain.GrantRevoked, 30*time.Second)
	if a, r := e.Mock.Calls("Apply"), e.Mock.Calls("Revoke"); a != 1 || r != 1 {
		t.Fatalf("Apply=%d Revoke=%d", a, r)
	}
	e.VerifyChain("request", reqID)
	e.VerifyChain("grant", gid)

	d := &jobs.Dispatcher{Store: e.Store}
	for {
		n, err := d.DispatchOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	if n := e.Count(`SELECT count(*) FROM outbox WHERE state <> 'DELIVERED'`); n != 0 {
		t.Fatalf("%d undelivered outbox rows", n)
	}
	if n := e.Count(`SELECT count(*) FROM notification_deliveries WHERE recipient_id = $1 AND template = $2`, e.User, audit.TopicGrantStateChanged); n < 8 {
		t.Fatalf("%d portal notifications for grant transitions", n)
	}
}
