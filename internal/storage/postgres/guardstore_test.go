//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

type seed struct {
	t     *testing.T
	pool  *pgxpool.Pool
	q     *db.Queries
	admin uuid.UUID
}

// resource discovers a non-edge resource. tagged = carries the scope protect tag;
// sel is "" (unselected), "MANAGEABLE" or "EXCLUDED".
func (s seed) resource(key string, tagged bool, sel string, observed time.Time) {
	s.t.Helper()
	ctx := context.Background()
	r, err := s.q.UpsertResource(ctx, db.UpsertResourceParams{Provider: "mock", Key: key, Kind: "resource",
		ParentKeys: []string{}, ProviderIds: []byte(`{}`), Metadata: []byte(`{}`)})
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.q.UpsertTagObservation(ctx, db.UpsertTagObservationParams{ResourceID: r.ID, Key: key,
		TagProtected: tagged, TagEvidence: []byte(`{"tags":{}}`), ObservedAt: observed, EvidenceDigest: "sha256:" + key}); err != nil {
		s.t.Fatal(err)
	}
	if sel != "" {
		reason := "reviewed"
		if _, err := s.q.SetAdminSelection(ctx, db.SetAdminSelectionParams{Key: key, Selection: &sel, SelectedBy: &s.admin,
			SelectionReason: &reason, SelectedAt: &observed}); err != nil {
			s.t.Fatal(err)
		}
	}
}

// undiscovered registers a resource that discovery has never observed (no protected_resources row).
func (s seed) undiscovered(key string) {
	s.t.Helper()
	if _, err := s.q.UpsertResource(context.Background(), db.UpsertResourceParams{Provider: "mock", Key: key, Kind: "resource",
		ParentKeys: []string{}, ProviderIds: []byte(`{}`), Metadata: []byte(`{}`)}); err != nil {
		s.t.Fatal(err)
	}
}

func (s seed) edge(key string, parents ...string) {
	s.t.Helper()
	if _, err := s.q.UpsertResource(context.Background(), db.UpsertResourceParams{Provider: "mock", Key: key, Kind: "edge",
		ParentKeys: parents, ProviderIds: []byte(`{}`), Metadata: []byte(`{}`)}); err != nil {
		s.t.Fatal(err)
	}
}

func (s seed) assignment(edge string, broker bool, state string, removable bool) {
	s.t.Helper()
	if _, err := s.q.InsertAssignment(context.Background(), db.InsertAssignmentParams{Provider: "mock", EdgeKey: edge,
		BrokerCreated: broker, State: state, Removable: removable, ProviderIds: []byte(`{}`)}); err != nil {
		s.t.Fatal(err)
	}
}

func newSeed(t *testing.T) (seed, postgres.GuardStore) {
	t.Helper()
	pool := newStore(t).Pool
	q := db.New(pool)
	return seed{t, pool, q, identity(t, q).ID}, postgres.NewGuardStore(q)
}

// TestEvidenceClassification is the F.10 matrix: tag wins, MANAGEABLE + fresh
// is the only eligible class, everything else fails closed.
func TestEvidenceClassification(t *testing.T) {
	s, gs := newSeed(t)
	obs := time.Now().UTC().Truncate(time.Microsecond)
	s.resource("mock/s/user/u", false, "MANAGEABLE", obs)
	cases := []struct {
		name   string
		setup  func(parent string)
		want   error
		status guard.TerraformStatus
	}{
		{"tagged+MANAGEABLE", func(k string) { s.resource(k, true, "MANAGEABLE", obs) }, guard.ErrProtectedTerraform, guard.ProtectedTerraform},
		{"tagged+unselected", func(k string) { s.resource(k, true, "", obs) }, guard.ErrProtectedTerraform, guard.ProtectedTerraform},
		{"tagged+EXCLUDED", func(k string) { s.resource(k, true, "EXCLUDED", obs) }, guard.ErrProtectedTerraform, guard.ProtectedTerraform},
		{"untagged+MANAGEABLE+fresh", func(k string) { s.resource(k, false, "MANAGEABLE", obs) }, nil, guard.ConfirmedNonTerraform},
		{"untagged+unselected", func(k string) { s.resource(k, false, "", obs) }, guard.ErrOwnershipUnknown, guard.Unknown},
		{"untagged+EXCLUDED", func(k string) { s.resource(k, false, "EXCLUDED", obs) }, guard.ErrOwnershipUnknown, guard.Unknown},
		{"undiscovered", func(k string) { s.undiscovered(k) }, guard.ErrOwnershipUnknown, guard.Unknown},
		{"unregistered", func(string) {}, guard.ErrOwnershipUnknown, guard.Unknown},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			parent := fmt.Sprintf("mock/s/repo/%d", i)
			edge := parent + "/collab/u"
			c.setup(parent)
			s.edge(edge, parent, "mock/s/user/u")
			g, err := guard.New(gs, 24*time.Hour, func() time.Time { return obs.Add(time.Hour) })
			if err != nil {
				t.Fatal(err)
			}
			snap, err := g.Check(context.Background(), guard.Operation{ResourceKeys: []string{parent, "mock/s/user/u"},
				EdgeKey: edge, Duration: time.Hour})
			if (c.want == nil) != (err == nil) || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("Check err = %v, want %v", err, c.want)
			}
			if snap.Terraform != c.status {
				t.Errorf("snapshot class %s, want %s", snap.Terraform, c.status)
			}
			if c.want == nil && snap.Edge != guard.EdgeAbsent {
				t.Errorf("edge %s", snap.Edge)
			}
		})
	}
}

func TestEvidenceStaleAndEdgeParents(t *testing.T) {
	s, gs := newSeed(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-25 * time.Hour).Truncate(time.Microsecond)
	fresh := time.Now().UTC().Truncate(time.Microsecond)
	s.resource("mock/s/repo/old", false, "MANAGEABLE", old)
	s.resource("mock/s/repo/new", false, "MANAGEABLE", fresh)
	s.resource("mock/s/repo/tf", true, "", fresh)
	s.edge("mock/s/edge/stale", "mock/s/repo/old")
	s.edge("mock/s/edge/mixed", "mock/s/repo/new", "mock/s/repo/tf")
	s.edge("mock/s/edge/fresh", "mock/s/repo/new")
	g, _ := guard.New(gs, 24*time.Hour, time.Now)

	// Stale observation: guard TTL fails it with ErrEvidenceStale.
	if _, err := g.Check(ctx, guard.Operation{ResourceKeys: []string{"mock/s/repo/old"}, EdgeKey: "mock/s/edge/stale", Duration: time.Hour}); !errors.Is(err, guard.ErrEvidenceStale) {
		t.Errorf("stale: %v", err)
	}
	// Guard TTL shorter than the row TTL: the guard itself reports stale, not unknown.
	gShort, _ := guard.New(gs, time.Hour, func() time.Time { return fresh.Add(2 * time.Hour) })
	if _, err := gShort.Check(ctx, guard.Operation{ResourceKeys: []string{"mock/s/repo/new"}, EdgeKey: "mock/s/edge/fresh", Duration: time.Hour}); !errors.Is(err, guard.ErrEvidenceStale) || errors.Is(err, guard.ErrOwnershipUnknown) {
		t.Errorf("guard ttl: %v", err)
	}
	// An edge with one protected parent is protected, whatever the other parent says.
	if _, err := g.Check(ctx, guard.Operation{ResourceKeys: []string{"mock/s/repo/new", "mock/s/repo/tf"}, EdgeKey: "mock/s/edge/mixed", Duration: time.Hour}); !errors.Is(err, guard.ErrProtectedTerraform) {
		t.Errorf("mixed parents: %v", err)
	}
	ev, ok, err := gs.TerraformEvidence(ctx, "mock/s/edge/mixed")
	if err != nil || !ok || ev.Status != guard.ProtectedTerraform {
		t.Errorf("edge evidence = %+v %v %v", ev, ok, err)
	}
	// Edge VerifiedAt is the oldest parent observation.
	older := fresh.Add(-23 * time.Hour)
	s.resource("mock/s/repo/older", false, "MANAGEABLE", older)
	s.edge("mock/s/edge/two", "mock/s/repo/new", "mock/s/repo/older")
	ev, _, _ = gs.TerraformEvidence(ctx, "mock/s/edge/two")
	if ev.Status != guard.ConfirmedNonTerraform || !ev.VerifiedAt.Equal(older) {
		t.Errorf("two-parent edge evidence = %+v, want CONFIRMED at %v", ev, older)
	}
	// The caller cannot narrow the parent set.
	if _, err := g.Check(ctx, guard.Operation{ResourceKeys: []string{"mock/s/repo/new"}, EdgeKey: "mock/s/edge/mixed", Duration: time.Hour}); !errors.Is(err, guard.ErrScopeMismatch) {
		t.Errorf("narrowed parents: %v", err)
	}

	parents, ok, err := gs.EdgeParents(ctx, "mock/s/edge/mixed")
	if err != nil || !ok || !slices.Equal(parents, []string{"mock/s/repo/new", "mock/s/repo/tf"}) {
		t.Errorf("EdgeParents = %v %v %v", parents, ok, err)
	}
	if _, ok, err := gs.EdgeParents(ctx, "mock/s/repo/new"); ok || err != nil {
		t.Errorf("a resource is not an edge: ok=%v err=%v", ok, err)
	}
	if _, ok, err := gs.EdgeParents(ctx, "mock/none"); ok || err != nil {
		t.Errorf("unknown edge: ok=%v err=%v", ok, err)
	}

	// A shorter per-row TTL also fails closed as stale.
	if err := s.exec(`UPDATE protected_resources SET ttl_seconds=1, observed_at=now()-interval '10 seconds' WHERE key='mock/s/repo/new'`); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Check(ctx, guard.Operation{ResourceKeys: []string{"mock/s/repo/new"}, EdgeKey: "mock/s/edge/fresh", Duration: time.Hour}); !errors.Is(err, guard.ErrEvidenceStale) {
		t.Errorf("row ttl: %v", err)
	}
}

func (s seed) exec(sql string) error {
	_, err := s.pool.Exec(context.Background(), sql)
	return err
}

func TestGuardStoreEdges(t *testing.T) {
	s, gs := newSeed(t)
	ctx := context.Background()
	obs := time.Now().UTC()
	s.resource("mock/s/repo/r", false, "MANAGEABLE", obs)
	for _, e := range []string{"owned", "drift", "observed", "revoking", "ambiguous", "gone", "unremovable"} {
		s.edge("mock/s/repo/r/collab/"+e, "mock/s/repo/r")
	}
	s.assignment("mock/s/repo/r/collab/owned", true, "PRESENT_VERIFIED", true)
	s.assignment("mock/s/repo/r/collab/drift", true, "PRESENT_VERIFIED", true)
	s.assignment("mock/s/repo/r/collab/observed", false, "OBSERVED", false)
	s.assignment("mock/s/repo/r/collab/revoking", true, "REVOKING", true)
	s.assignment("mock/s/repo/r/collab/ambiguous", true, "AMBIGUOUS", true)
	s.assignment("mock/s/repo/r/collab/gone", true, "REMOVED_VERIFIED", true)
	s.assignment("mock/s/repo/r/collab/unremovable", true, "PRESENT_VERIFIED", false)
	if err := s.exec(`INSERT INTO drift_events(provider,edge_key,kind) VALUES('mock','mock/s/repo/r/collab/drift','EXTERNAL_CHANGE')`); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		ok   bool
		want guard.Edge
	}{
		"owned":       {true, guard.Edge{BrokerCreated: true, Removable: true, Shareable: true}},
		"drift":       {true, guard.Edge{BrokerCreated: true, Removable: false}},
		"observed":    {true, guard.Edge{BrokerCreated: false, Removable: false}},
		"revoking":    {true, guard.Edge{BrokerCreated: true, Removable: true}}, // removable, never shareable
		"ambiguous":   {true, guard.Edge{BrokerCreated: true, Removable: false}},
		"gone":        {false, guard.Edge{}},
		"unremovable": {true, guard.Edge{BrokerCreated: true, Removable: false}},
	}
	g, _ := guard.New(gs, 24*time.Hour, time.Now)
	for name, c := range cases {
		key := "mock/s/repo/r/collab/" + name
		got, ok, err := gs.Edge(ctx, key)
		if err != nil || ok != c.ok || got != c.want {
			t.Errorf("%s: Edge = %+v %v %v, want %+v %v", name, got, ok, err, c.want, c.ok)
		}
		err = g.AuthorizeOwnedRevocation(ctx, []string{"mock/s/repo/r"}, key)
		if (err == nil) != (c.ok && c.want.Removable) {
			t.Errorf("%s: AuthorizeOwnedRevocation = %v", name, err)
		}
		if err != nil && !errors.Is(err, guard.ErrUnsafeRevocation) {
			t.Errorf("%s: want ErrUnsafeRevocation, got %v", name, err)
		}
	}

	// A database failure is never an allow.
	s.pool.Close()
	if err := g.AuthorizeOwnedRevocation(ctx, []string{"mock/s/repo/r"}, "mock/s/repo/r/collab/owned"); !errors.Is(err, guard.ErrOwnershipUnknown) {
		t.Errorf("closed pool: %v", err)
	}
	if _, _, err := gs.TerraformEvidence(ctx, "mock/s/repo/r"); err == nil {
		t.Error("closed pool: TerraformEvidence returned no error")
	}
}
