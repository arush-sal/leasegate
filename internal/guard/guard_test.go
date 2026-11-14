package guard_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
)

var now = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

const (
	repo = "github/1234/repo/5678"
	edge = "github/1234/repo/5678/collab/42"
)

// fakeStore is the server-side ownership registry used by tests.
type fakeStore struct {
	mu       sync.Mutex
	evidence map[string]guard.Evidence
	edges    map[string]guard.Edge
	err      error
}

func (s *fakeStore) TerraformEvidence(_ context.Context, key string) (guard.Evidence, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return guard.Evidence{}, false, s.err
	}
	e, ok := s.evidence[key]
	return e, ok, nil
}

func (s *fakeStore) Edge(_ context.Context, key string) (guard.Edge, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return guard.Edge{}, false, s.err
	}
	e, ok := s.edges[key]
	return e, ok, nil
}

func fresh(status guard.TerraformStatus) guard.Evidence {
	return guard.Evidence{Status: status, VerifiedAt: now.Add(-time.Hour), Digest: "sha256:abc"}
}

// store returns a store where repo and edge are fresh CONFIRMED_NON_TF and the edge is broker owned.
func store() *fakeStore {
	return &fakeStore{
		evidence: map[string]guard.Evidence{repo: fresh(guard.ConfirmedNonTerraform), edge: fresh(guard.ConfirmedNonTerraform)},
		edges:    map[string]guard.Edge{edge: {BrokerCreated: true, Removable: true}},
	}
}

func newGuard(t *testing.T, s guard.Store) *guard.Guard {
	t.Helper()
	g, err := guard.New(s, 24*time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func grant() guard.Operation {
	return guard.Operation{ResourceKeys: []string{repo}, EdgeKey: edge, Duration: 6 * time.Hour}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*fakeStore)
		op      func() guard.Operation
		want    error
		wantTF  guard.TerraformStatus
		wantEdg guard.EdgeState
	}{
		{name: "fresh non-TF grant allowed", op: grant, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned},
		{
			name:   "T-01 protected resource",
			mutate: func(s *fakeStore) { s.evidence[repo] = fresh(guard.ProtectedTerraform) },
			op:     grant, want: guard.ErrProtectedTerraform, wantTF: guard.ProtectedTerraform,
		},
		{
			name:   "T-01 protected edge only",
			mutate: func(s *fakeStore) { s.evidence[edge] = fresh(guard.ProtectedTerraform) },
			op:     grant, want: guard.ErrProtectedTerraform, wantTF: guard.ProtectedTerraform,
		},
		{
			name: "protected wins over stale and unknown",
			mutate: func(s *fakeStore) {
				s.evidence[repo] = guard.Evidence{Status: guard.ProtectedTerraform, VerifiedAt: now.Add(-48 * time.Hour)}
				s.evidence[edge] = fresh(guard.Unknown)
			},
			op: grant, want: guard.ErrProtectedTerraform, wantTF: guard.ProtectedTerraform,
		},
		{
			name:   "T-02 missing resource evidence",
			mutate: func(s *fakeStore) { delete(s.evidence, repo) },
			op:     grant, want: guard.ErrOwnershipUnknown, wantTF: guard.Unknown,
		},
		{
			name:   "T-02 missing edge evidence",
			mutate: func(s *fakeStore) { delete(s.evidence, edge) },
			op:     grant, want: guard.ErrOwnershipUnknown, wantTF: guard.Unknown,
		},
		{
			name:   "UNKNOWN status",
			mutate: func(s *fakeStore) { s.evidence[repo] = fresh(guard.Unknown) },
			op:     grant, want: guard.ErrOwnershipUnknown, wantTF: guard.Unknown,
		},
		{
			name:   "unrecognized status string",
			mutate: func(s *fakeStore) { s.evidence[repo] = fresh("NON_TF_PROBABLY") },
			op:     grant, want: guard.ErrOwnershipUnknown, wantTF: guard.Unknown,
		},
		{
			name:   "store error fails closed",
			mutate: func(s *fakeStore) { s.err = errors.New("db down") },
			op:     grant, want: guard.ErrOwnershipUnknown, wantTF: guard.Unknown,
		},
		{
			name: "T-02 stale evidence",
			mutate: func(s *fakeStore) {
				s.evidence[edge] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-24*time.Hour - time.Second)}
			},
			op: grant, want: guard.ErrEvidenceStale, wantTF: guard.Unknown,
		},
		{
			name: "evidence from the future is stale",
			mutate: func(s *fakeStore) {
				s.evidence[edge] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(time.Minute)}
			},
			op: grant, want: guard.ErrEvidenceStale, wantTF: guard.Unknown,
		},
		{
			name: "evidence exactly at TTL is fresh",
			mutate: func(s *fakeStore) {
				s.evidence[edge] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-24 * time.Hour)}
			},
			op: grant, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "no edge key", op: func() guard.Operation {
				op := grant()
				op.EdgeKey = ""
				return op
			},
			want: guard.ErrInvalidOperation, wantTF: guard.Unknown,
		},
		{
			name: "no resource keys", op: func() guard.Operation {
				op := grant()
				op.ResourceKeys = nil
				return op
			},
			want: guard.ErrInvalidOperation, wantTF: guard.Unknown,
		},
		{
			name: "non-positive grant duration", op: func() guard.Operation {
				op := grant()
				op.Duration = 0
				return op
			},
			want: guard.ErrInvalidOperation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "emergency at 3600s allowed", op: func() guard.Operation {
				op := grant()
				op.Emergency, op.Duration, op.Reason = true, time.Hour, "INC-1"
				return op
			},
			wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "T-29 emergency 7200s", op: func() guard.Operation {
				op := grant()
				op.Emergency, op.Duration, op.Reason = true, 2*time.Hour, "INC-1"
				return op
			},
			want: guard.ErrEmergencyCap, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "T-29 emergency 3601s", op: func() guard.Operation {
				op := grant()
				op.Emergency, op.Duration, op.Reason = true, time.Hour+time.Second, "INC-1"
				return op
			},
			want: guard.ErrEmergencyCap, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "emergency without reason", op: func() guard.Operation {
				op := grant()
				op.Emergency, op.Duration, op.Reason = true, time.Hour, "  "
				return op
			},
			want: guard.ErrReasonRequired, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "T-29 emergency on TF target", mutate: func(s *fakeStore) { s.evidence[repo] = fresh(guard.ProtectedTerraform) },
			op: func() guard.Operation {
				op := grant()
				op.Emergency, op.Duration, op.Reason = true, time.Hour, "INC-1"
				return op
			},
			want: guard.ErrProtectedTerraform, wantTF: guard.ProtectedTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "destructive on broker-owned removable edge", op: func() guard.Operation {
				return guard.Operation{ResourceKeys: []string{repo}, EdgeKey: edge, Destructive: true}
			},
			wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "destructive on preexisting edge", mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{BrokerCreated: false, Removable: true} },
			op: func() guard.Operation {
				return guard.Operation{ResourceKeys: []string{repo}, EdgeKey: edge, Destructive: true}
			},
			want: guard.ErrUnsafeRevocation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeObserved,
		},
		{
			name: "destructive on non-removable broker edge", mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{BrokerCreated: true} },
			op: func() guard.Operation {
				return guard.Operation{ResourceKeys: []string{repo}, EdgeKey: edge, Destructive: true}
			},
			want: guard.ErrUnsafeRevocation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "destructive on unknown edge", mutate: func(s *fakeStore) { delete(s.edges, edge) },
			op: func() guard.Operation {
				return guard.Operation{ResourceKeys: []string{repo}, EdgeKey: edge, Destructive: true}
			},
			want: guard.ErrUnsafeRevocation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := store()
			if tt.mutate != nil {
				tt.mutate(s)
			}
			snap, err := newGuard(t, s).Check(context.Background(), tt.op())
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if snap.Terraform != tt.wantTF {
				t.Errorf("snapshot terraform = %q, want %q", snap.Terraform, tt.wantTF)
			}
			if tt.wantEdg != "" && snap.Edge != tt.wantEdg {
				t.Errorf("snapshot edge = %q, want %q", snap.Edge, tt.wantEdg)
			}
		})
	}
}

func TestSnapshotDigestDeterministic(t *testing.T) {
	g := newGuard(t, store())
	op := grant()
	op.ResourceKeys = []string{repo, "github/1234/team/9"}
	a, _ := g.Check(context.Background(), op)
	op.ResourceKeys = []string{"github/1234/team/9", repo}
	b, _ := g.Check(context.Background(), op)
	if a.EvidenceDigest == "" || a.EvidenceDigest != b.EvidenceDigest {
		t.Fatalf("digest not order independent: %q vs %q", a.EvidenceDigest, b.EvidenceDigest)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Second, 25 * time.Hour} {
		if _, err := guard.New(store(), ttl, nil); err == nil {
			t.Errorf("ttl %v accepted", ttl)
		}
	}
	if _, err := guard.New(nil, time.Hour, nil); err == nil {
		t.Error("nil store accepted")
	}
}

func TestNilGuardFailsClosed(t *testing.T) {
	var g *guard.Guard
	if _, err := g.Check(context.Background(), grant()); !errors.Is(err, guard.ErrInvalidOperation) {
		t.Fatalf("nil guard err = %v", err)
	}
}

// T-24: owned revocation path needs no OPA, but still enforces every guard.
func TestAuthorizeOwnedRevocation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fakeStore)
		want   error
	}{
		{name: "broker-owned edge revocable"},
		{name: "preexisting edge kept", mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{Removable: true} }, want: guard.ErrUnsafeRevocation},
		{name: "TF adopted edge held", mutate: func(s *fakeStore) { s.evidence[edge] = fresh(guard.ProtectedTerraform) }, want: guard.ErrProtectedTerraform},
		{name: "stale evidence held", mutate: func(s *fakeStore) {
			s.evidence[repo] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-25 * time.Hour)}
		}, want: guard.ErrEvidenceStale},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := store()
			if tt.mutate != nil {
				tt.mutate(s)
			}
			err := newGuard(t, s).AuthorizeOwnedRevocation(context.Background(), []string{repo}, edge)
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}
