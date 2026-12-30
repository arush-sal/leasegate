package guard_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
)

// The admin force-revoke path (rc.6): parent evidence an operator may
// override and a non-removable edge are reported, never denied; anything that
// cannot prove the edge is LeaseGate's own is a refusal.
func TestAuthorizeForcedRevocation(t *testing.T) {
	for _, c := range []struct {
		name      string
		mut       func(*fakeStore)
		keys      []string
		overrides []string
		refuse    error
	}{
		{name: "fresh owned", mut: owned},
		{name: "stale parent", mut: func(s *fakeStore) {
			owned(s)
			s.evidence[repo] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-25 * time.Hour)}
		}, overrides: []string{guard.OverrideEvidence}},
		{name: "unselected parent", mut: func(s *fakeStore) { owned(s); s.evidence[repo] = fresh(guard.Unknown) },
			overrides: []string{guard.OverrideEvidence}},
		{name: "undiscovered parent", mut: func(s *fakeStore) { owned(s); delete(s.evidence, repo) },
			overrides: []string{guard.OverrideEvidence}},
		{name: "protect tag after apply", mut: func(s *fakeStore) { owned(s); s.evidence[repo] = fresh(guard.ProtectedTerraform) },
			overrides: []string{guard.OverrideProtectTag}},
		{name: "protected and stale", mut: func(s *fakeStore) {
			owned(s)
			s.evidence[repo] = fresh(guard.ProtectedTerraform)
			s.evidence[edge] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-25 * time.Hour)}
		}, overrides: []string{guard.OverrideEvidence, guard.OverrideProtectTag}},
		{name: "ambiguous or drifted edge", mut: func(s *fakeStore) { s.edges[edge] = guard.Edge{BrokerCreated: true} },
			overrides: []string{guard.OverrideNotRemovable}},
		{name: "observed edge", mut: func(s *fakeStore) { s.edges[edge] = guard.Edge{} }, refuse: guard.ErrUnsafeRevocation},
		{name: "no edge record", refuse: guard.ErrUnsafeRevocation},
		{name: "scope mismatch", mut: owned, keys: []string{other}, refuse: guard.ErrScopeMismatch},
		{name: "unknown parents", mut: func(s *fakeStore) { owned(s); delete(s.parents, edge) }, refuse: guard.ErrOwnershipUnknown},
		{name: "row ttl elapsed", mut: func(s *fakeStore) { owned(s); s.tfErr = fmt.Errorf("%w: row ttl", guard.ErrEvidenceStale) },
			overrides: []string{guard.OverrideEvidence}},
		{name: "evidence read failure", mut: func(s *fakeStore) { owned(s); s.tfErr = errors.New("db down") }, refuse: guard.ErrOwnershipUnknown},
		{name: "edge read failure", mut: func(s *fakeStore) { s.edgeErr = errors.New("db down") }, refuse: guard.ErrOwnershipUnknown},
		{name: "no keys", mut: owned, keys: []string{}, refuse: guard.ErrInvalidOperation},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := store()
			if c.mut != nil {
				c.mut(s)
			}
			keys := c.keys
			if keys == nil {
				keys = []string{repo}
			}
			got, err := newGuard(t, s).AuthorizeForcedRevocation(context.Background(), keys, edge)
			if c.refuse != nil {
				if !errors.Is(err, c.refuse) {
					t.Fatalf("err %v, want %v", err, c.refuse)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !slices.Equal(got.Overrides, c.overrides) {
				t.Fatalf("overrides %q, want %q", got.Overrides, c.overrides)
			}
			if (len(c.overrides) == 0) != (got.Findings == nil) {
				t.Fatalf("findings %v with overrides %q", got.Findings, got.Overrides)
			}
		})
	}
	var nilGuard *guard.Guard
	if _, err := nilGuard.AuthorizeForcedRevocation(context.Background(), []string{repo}, edge); !errors.Is(err, guard.ErrInvalidOperation) {
		t.Fatalf("nil guard: %v", err)
	}
}
