package guard_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
)

var now = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

const (
	repo  = "github/1234/repo/5678"
	edge  = "github/1234/repo/5678/collab/42"
	other = "github/1234/repo/9999" // fresh CONFIRMED_NON_TF, unrelated to edge
	team  = "github/1234/team/9"
)

// fakeStore is the server-side ownership registry used by tests.
type fakeStore struct {
	mu       sync.Mutex
	evidence map[string]guard.Evidence
	edges    map[string]guard.Edge
	parents  map[string][]string
	tfErr    error // fails TerraformEvidence reads only
	edgeErr  error // fails Edge and EdgeParents reads only
}

func (s *fakeStore) TerraformEvidence(_ context.Context, key string) (guard.Evidence, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tfErr != nil {
		return guard.Evidence{}, false, s.tfErr
	}
	e, ok := s.evidence[key]
	return e, ok, nil
}

func (s *fakeStore) Edge(_ context.Context, key string) (guard.Edge, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.edgeErr != nil {
		return guard.Edge{}, false, s.edgeErr
	}
	e, ok := s.edges[key]
	return e, ok, nil
}

func (s *fakeStore) EdgeParents(_ context.Context, key string) ([]string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.edgeErr != nil {
		return nil, false, s.edgeErr
	}
	p, ok := s.parents[key]
	return p, ok, nil
}

func fresh(status guard.TerraformStatus) guard.Evidence {
	return guard.Evidence{Status: status, VerifiedAt: now.Add(-time.Hour), Digest: "sha256:abc"}
}

// store returns a store where repo, other and edge are fresh CONFIRMED_NON_TF,
// repo is the edge's only canonical parent, and the edge does not exist yet.
func store() *fakeStore {
	return &fakeStore{
		evidence: map[string]guard.Evidence{
			repo: fresh(guard.ConfirmedNonTerraform), other: fresh(guard.ConfirmedNonTerraform), edge: fresh(guard.ConfirmedNonTerraform),
		},
		edges:   map[string]guard.Edge{},
		parents: map[string][]string{edge: {repo}},
	}
}

// owned records the edge as a proven broker-owned removable edge.
func owned(s *fakeStore) { s.edges[edge] = guard.Edge{BrokerCreated: true, Removable: true} }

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

func emergencyOp() guard.Operation {
	op := grant()
	op.Emergency, op.Admin, op.Duration, op.Reason = true, true, time.Hour, "INC-1"
	return op
}

func adminRevoke() guard.Operation {
	return guard.Operation{ResourceKeys: []string{repo}, EdgeKey: edge, Destructive: true, Admin: true, Reason: "offboarding"}
}

func TestCheck(t *testing.T) {
	with := func(op guard.Operation, f func(*guard.Operation)) func() guard.Operation {
		return func() guard.Operation { f(&op); return op }
	}
	tests := []struct {
		name    string
		mutate  func(*fakeStore)
		op      func() guard.Operation
		want    error
		wantTF  guard.TerraformStatus
		wantEdg guard.EdgeState
	}{
		{name: "fresh non-TF grant onto absent edge allowed", op: grant, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent},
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
			name:   "evidence store error fails closed",
			mutate: func(s *fakeStore) { s.tfErr = errors.New("db down") },
			op:     grant, want: guard.ErrOwnershipUnknown, wantTF: guard.Unknown,
		},
		{
			name:   "edge store error alone fails closed for a grant",
			mutate: func(s *fakeStore) { s.edgeErr = errors.New("db down") },
			op:     grant, want: guard.ErrOwnershipUnknown, wantTF: guard.ConfirmedNonTerraform,
		},
		{
			name:   "edge store error alone fails closed for a revoke",
			mutate: func(s *fakeStore) { owned(s); s.edgeErr = errors.New("db down") },
			op:     adminRevoke, want: guard.ErrOwnershipUnknown, wantTF: guard.ConfirmedNonTerraform,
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
			op: grant, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
		},
		{name: "no edge key", op: with(grant(), func(op *guard.Operation) { op.EdgeKey = "" }), want: guard.ErrInvalidOperation, wantTF: guard.Unknown},
		{name: "no resource keys", op: with(grant(), func(op *guard.Operation) { op.ResourceKeys = nil }), want: guard.ErrInvalidOperation, wantTF: guard.Unknown},
		{
			name: "zero grant duration", op: with(grant(), func(op *guard.Operation) { op.Duration = 0 }),
			want: guard.ErrInvalidOperation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
		},
		{
			name: "negative grant duration", op: with(grant(), func(op *guard.Operation) { op.Duration = -time.Second }),
			want: guard.ErrInvalidOperation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
		},
		// Spec 7.5: a write onto any existing edge is an upsert (GH-011 / H5b, EKS K6b) and is refused.
		{
			name:   "grant onto preexisting GitHub membership",
			mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{} },
			op:     grant, want: guard.ErrEdgeExists, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeObserved,
		},
		{
			name:   "emergency onto preexisting GitHub membership",
			mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{Removable: true} },
			op:     emergencyOp, want: guard.ErrEdgeExists, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeObserved,
		},
		{
			name:   "grant onto broker-owned edge (no reuse path yet)",
			mutate: owned,
			op:     grant, want: guard.ErrEdgeExists, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{name: "emergency at 3600s allowed", op: emergencyOp, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent},
		{
			name: "T-29 emergency 7200s", op: with(emergencyOp(), func(op *guard.Operation) { op.Duration = 2 * time.Hour }),
			want: guard.ErrEmergencyCap, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
		},
		{
			name: "T-29 emergency 3601s", op: with(emergencyOp(), func(op *guard.Operation) { op.Duration = time.Hour + time.Second }),
			want: guard.ErrEmergencyCap, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
		},
		{
			name: "emergency without reason", op: with(emergencyOp(), func(op *guard.Operation) { op.Reason = "  " }),
			want: guard.ErrReasonRequired, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
		},
		{
			name: "emergency by non-admin", op: with(emergencyOp(), func(op *guard.Operation) { op.Admin = false }),
			want: guard.ErrAdminRequired, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
		},
		{
			name: "T-29 emergency on TF target", mutate: func(s *fakeStore) { s.evidence[repo] = fresh(guard.ProtectedTerraform) },
			op: emergencyOp, want: guard.ErrProtectedTerraform, wantTF: guard.ProtectedTerraform, wantEdg: guard.EdgeAbsent,
		},
		{name: "admin revoke of broker-owned removable edge", mutate: owned, op: adminRevoke, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned},
		{
			name: "admin revoke by non-admin", mutate: owned, op: with(adminRevoke(), func(op *guard.Operation) { op.Admin = false }),
			want: guard.ErrAdminRequired, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "admin revoke without reason", mutate: owned, op: with(adminRevoke(), func(op *guard.Operation) { op.Reason = " " }),
			want: guard.ErrReasonRequired, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{
			name: "admin revoke of preexisting edge", mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{BrokerCreated: false, Removable: true} },
			op: adminRevoke, want: guard.ErrUnsafeRevocation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeObserved,
		},
		{
			name: "admin revoke of non-removable broker edge", mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{BrokerCreated: true} },
			op: adminRevoke, want: guard.ErrUnsafeRevocation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeBrokerOwned,
		},
		{name: "admin revoke of unknown edge", op: adminRevoke, want: guard.ErrUnsafeRevocation, wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent},
		// Codex finding 1: parents come from the Store, never from the caller.
		{
			name:   "protected canonical parent omitted from resource keys",
			mutate: func(s *fakeStore) { s.evidence[repo] = fresh(guard.ProtectedTerraform) },
			op:     with(grant(), func(op *guard.Operation) { op.ResourceKeys = []string{other} }),
			want:   guard.ErrScopeMismatch, wantTF: guard.ProtectedTerraform,
		},
		{
			name:   "protected canonical parent omitted is also reported as protected",
			mutate: func(s *fakeStore) { s.evidence[repo] = fresh(guard.ProtectedTerraform) },
			op:     with(grant(), func(op *guard.Operation) { op.ResourceKeys = []string{other} }),
			want:   guard.ErrProtectedTerraform, wantTF: guard.ProtectedTerraform,
		},
		{
			name: "one of two canonical parents omitted",
			mutate: func(s *fakeStore) {
				s.parents[edge] = []string{repo, team}
				s.evidence[team] = fresh(guard.ConfirmedNonTerraform)
			},
			op: grant, want: guard.ErrScopeMismatch, wantTF: guard.ConfirmedNonTerraform,
		},
		{
			name: "extra unrelated resource key", op: with(grant(), func(op *guard.Operation) { op.ResourceKeys = []string{repo, other} }),
			want: guard.ErrScopeMismatch, wantTF: guard.ConfirmedNonTerraform,
		},
		{
			name: "unknown edge (no canonical parents)", mutate: func(s *fakeStore) { delete(s.parents, edge) },
			op: grant, want: guard.ErrOwnershipUnknown, wantTF: guard.ConfirmedNonTerraform,
		},
		{
			name: "empty canonical parent list", mutate: func(s *fakeStore) { s.parents[edge] = nil },
			op: grant, want: guard.ErrOwnershipUnknown, wantTF: guard.ConfirmedNonTerraform,
		},
		{
			name: "duplicate supplied keys still match canonical set", op: with(grant(), func(op *guard.Operation) { op.ResourceKeys = []string{repo, repo} }),
			wantTF: guard.ConfirmedNonTerraform, wantEdg: guard.EdgeAbsent,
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
			if err == nil && !slices.Equal(snap.ResourceKeys, []string{repo}) {
				t.Errorf("snapshot resource keys = %q, want canonical [%s]", snap.ResourceKeys, repo)
			}
		})
	}
}

func TestSnapshotDigestDeterministic(t *testing.T) {
	s := store()
	s.parents[edge] = []string{team, repo}
	s.evidence[team] = fresh(guard.ConfirmedNonTerraform)
	g := newGuard(t, s)
	op := grant()
	op.ResourceKeys = []string{repo, team}
	a, errA := g.Check(context.Background(), op)
	op.ResourceKeys = []string{team, repo}
	b, errB := g.Check(context.Background(), op)
	if errA != nil || errB != nil {
		t.Fatalf("errs = %v, %v", errA, errB)
	}
	if a.EvidenceDigest == "" || a.EvidenceDigest != b.EvidenceDigest {
		t.Fatalf("digest not order independent: %q vs %q", a.EvidenceDigest, b.EvidenceDigest)
	}
	if !slices.Equal(a.ResourceKeys, []string{repo, team}) {
		t.Fatalf("snapshot resource keys = %q, want sorted canonical parents", a.ResourceKeys)
	}
}

// The evidence digest must bind each key's status and evidence digest, not just the key set.
func TestSnapshotDigestBindsContent(t *testing.T) {
	digest := func(mutate func(*fakeStore)) string {
		s := store()
		if mutate != nil {
			mutate(s)
		}
		snap, _ := newGuard(t, s).Check(context.Background(), grant())
		return snap.EvidenceDigest
	}
	base := digest(nil)
	for name, m := range map[string]func(*fakeStore){
		"status":          func(s *fakeStore) { s.evidence[edge] = fresh(guard.ProtectedTerraform) },
		"evidence digest": func(s *fakeStore) { e := s.evidence[repo]; e.Digest = "sha256:other"; s.evidence[repo] = e },
	} {
		if got := digest(m); got == base {
			t.Errorf("%s change did not change evidence digest %s", name, got)
		}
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
		keys   []string // defaults to [repo]
		want   error
	}{
		{name: "broker-owned edge revocable without admin or reason"},
		{name: "protected parent omitted", mutate: func(s *fakeStore) { s.evidence[repo] = fresh(guard.ProtectedTerraform) }, keys: []string{other}, want: guard.ErrProtectedTerraform},
		{name: "unrelated parent supplied", keys: []string{other}, want: guard.ErrScopeMismatch},
		{name: "unknown edge held", mutate: func(s *fakeStore) { delete(s.parents, edge) }, want: guard.ErrOwnershipUnknown},
		{name: "preexisting edge kept", mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{Removable: true} }, want: guard.ErrUnsafeRevocation},
		{name: "edge store error held", mutate: func(s *fakeStore) { s.edgeErr = errors.New("db down") }, want: guard.ErrOwnershipUnknown},
		{name: "TF adopted edge held", mutate: func(s *fakeStore) { s.evidence[edge] = fresh(guard.ProtectedTerraform) }, want: guard.ErrProtectedTerraform},
		{name: "stale evidence held", mutate: func(s *fakeStore) {
			s.evidence[repo] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-25 * time.Hour)}
		}, want: guard.ErrEvidenceStale},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := store()
			owned(s)
			if tt.mutate != nil {
				tt.mutate(s)
			}
			keys := tt.keys
			if keys == nil {
				keys = []string{repo}
			}
			err := newGuard(t, s).AuthorizeOwnedRevocation(context.Background(), keys, edge)
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// Codex P1 #2: withdrawing LeaseGate's own pending invitation needs no admin,
// reason or edge record (no edge exists yet), but never touches a protected
// target and requires fresh evidence like any provider write.
func TestAuthorizeInvitationCancel(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fakeStore)
		keys   []string // defaults to [repo]
		want   error
	}{
		{name: "fresh non-TF target, no edge record"},
		{name: "protected parent", mutate: func(s *fakeStore) { s.evidence[repo] = fresh(guard.ProtectedTerraform) }, want: guard.ErrProtectedTerraform},
		{name: "protected edge", mutate: func(s *fakeStore) { s.evidence[edge] = fresh(guard.ProtectedTerraform) }, want: guard.ErrProtectedTerraform},
		{name: "unrelated parent supplied", keys: []string{other}, want: guard.ErrScopeMismatch},
		{name: "unknown edge", mutate: func(s *fakeStore) { delete(s.parents, edge) }, want: guard.ErrOwnershipUnknown},
		{name: "edge store error", mutate: func(s *fakeStore) { s.edgeErr = errors.New("db down") }, want: guard.ErrOwnershipUnknown},
		{name: "stale evidence", mutate: func(s *fakeStore) {
			s.evidence[repo] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-25 * time.Hour)}
		}, want: guard.ErrEvidenceStale},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := store()
			if tt.mutate != nil {
				tt.mutate(s)
			}
			keys := tt.keys
			if keys == nil {
				keys = []string{repo}
			}
			err := newGuard(t, s).AuthorizeInvitationCancel(context.Background(), keys, edge)
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// Codex P1 #3 (T-05): a share only adds a grant reference to an exact
// verified broker-owned assignment (no provider write). It is reported as
// BROKER_OWNED_VERIFIED; any other edge is refused as existing access, and
// every Terraform, freshness, scope, admin and duration check still applies.
func TestCheckShare(t *testing.T) {
	share := func() guard.Operation { op := grant(); op.Share = true; return op }
	shareable := func(s *fakeStore) {
		s.edges[edge] = guard.Edge{BrokerCreated: true, Removable: true, Shareable: true}
	}
	tests := []struct {
		name    string
		mutate  func(*fakeStore)
		op      func() guard.Operation
		want    error
		wantEdg guard.EdgeState
	}{
		{name: "verified broker-owned assignment shared", mutate: shareable, op: share, wantEdg: guard.EdgeBrokerOwnedVerified},
		{name: "plain grant onto it still refused", mutate: shareable, op: grant, want: guard.ErrEdgeExists, wantEdg: guard.EdgeBrokerOwned},
		{name: "absent edge has nothing to share", op: share, want: guard.ErrEdgeExists, wantEdg: guard.EdgeAbsent},
		{name: "observed edge never shared", mutate: func(s *fakeStore) { s.edges[edge] = guard.Edge{} }, op: share, want: guard.ErrEdgeExists, wantEdg: guard.EdgeObserved},
		{name: "broker-owned but not verified (revoking, ambiguous, drift)", mutate: owned, op: share, want: guard.ErrEdgeExists, wantEdg: guard.EdgeBrokerOwned},
		{name: "protected target", mutate: func(s *fakeStore) { shareable(s); s.evidence[repo] = fresh(guard.ProtectedTerraform) }, op: share, want: guard.ErrProtectedTerraform},
		{name: "stale evidence", mutate: func(s *fakeStore) {
			shareable(s)
			s.evidence[repo] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-25 * time.Hour)}
		}, op: share, want: guard.ErrEvidenceStale},
		{name: "emergency share needs admin", mutate: shareable, op: func() guard.Operation {
			op := share()
			op.Emergency, op.Duration, op.Reason = true, time.Hour, "INC-1"
			return op
		}, want: guard.ErrAdminRequired},
		{name: "emergency cap", mutate: shareable, op: func() guard.Operation {
			op := emergencyOp()
			op.Share, op.Duration = true, 2*time.Hour
			return op
		}, want: guard.ErrEmergencyCap},
		{name: "destructive share invalid", mutate: shareable, op: func() guard.Operation {
			op := adminRevoke()
			op.Share = true
			return op
		}, want: guard.ErrInvalidOperation},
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
			if tt.wantEdg != "" && snap.Edge != tt.wantEdg {
				t.Fatalf("edge = %s, want %s", snap.Edge, tt.wantEdg)
			}
		})
	}
}

// CheckResources: every reached resource must be fresh CONFIRMED_NON_TF; protected wins, missing and stale deny.
func TestCheckResources(t *testing.T) {
	s := store()
	s.evidence[team] = fresh(guard.ProtectedTerraform)
	s.evidence["github/1234/repo/1"] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-48 * time.Hour)}
	g, err := guard.New(s, 24*time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		keys []string
		want error
	}{
		{[]string{repo, other}, nil},
		{[]string{repo, team}, guard.ErrProtectedTerraform},
		{[]string{repo, "github/1234/repo/404"}, guard.ErrOwnershipUnknown},
		{[]string{"github/1234/repo/1"}, guard.ErrEvidenceStale},
		{[]string{"github/1234/repo/404", team}, guard.ErrProtectedTerraform},
	} {
		if err := g.CheckResources(context.Background(), tc.keys); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%v: %v, want %v", tc.keys, err, tc.want)
		}
	}
}
