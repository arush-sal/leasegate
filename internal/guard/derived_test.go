package guard_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
)

// IAM edges need not exist to be requested: an edge with no stored row gets
// its parents and its evidence from the key grammar, so the guard still sees
// every parent (worst status, oldest observation) and fails closed otherwise.
func TestDerivedParents(t *testing.T) {
	const (
		user, pol, acct = "aws/1/iam/user/a", "aws/1/iam/policy/p", "aws/1"
		absent          = "aws/1/iam/user-policy/a/p"
	)
	derive := func(k string) ([]string, bool) {
		if strings.HasPrefix(k, "aws/1/iam/user-policy/") {
			return []string{user, pol, acct}, true
		}
		return nil, false
	}
	setup := func() *fakeStore {
		s := store()
		s.evidence[user], s.evidence[pol], s.evidence[acct] = fresh(guard.ConfirmedNonTerraform), fresh(guard.ConfirmedNonTerraform), fresh(guard.ConfirmedNonTerraform)
		return s
	}
	op := guard.Operation{ResourceKeys: []string{acct, pol, user}, EdgeKey: absent, Duration: time.Hour}

	g, _ := guard.New(guard.DerivedParents{Store: setup(), Derive: derive}, 24*time.Hour, func() time.Time { return now })
	snap, err := g.Check(context.Background(), op)
	if err != nil || snap.Terraform != guard.ConfirmedNonTerraform || !slices.Equal(snap.ResourceKeys, []string{acct, pol, user}) {
		t.Fatalf("absent derived edge: %+v %v", snap, err)
	}

	s := setup()
	s.evidence[pol] = fresh(guard.ProtectedTerraform)
	g, _ = guard.New(guard.DerivedParents{Store: s, Derive: derive}, 24*time.Hour, func() time.Time { return now })
	if _, err := g.Check(context.Background(), op); !errors.Is(err, guard.ErrProtectedTerraform) {
		t.Fatalf("protected parent = %v", err)
	}

	s = setup()
	delete(s.evidence, acct)
	g, _ = guard.New(guard.DerivedParents{Store: s, Derive: derive}, 24*time.Hour, func() time.Time { return now })
	if _, err := g.Check(context.Background(), op); !errors.Is(err, guard.ErrOwnershipUnknown) {
		t.Fatalf("undiscovered parent = %v", err)
	}

	s = setup()
	s.evidence[user] = guard.Evidence{Status: guard.ConfirmedNonTerraform, VerifiedAt: now.Add(-25 * time.Hour), Digest: "sha256:old"}
	g, _ = guard.New(guard.DerivedParents{Store: s, Derive: derive}, 24*time.Hour, func() time.Time { return now })
	if _, err := g.Check(context.Background(), op); !errors.Is(err, guard.ErrEvidenceStale) {
		t.Fatalf("stale parent = %v", err)
	}

	// A key outside the grammar still has no parents; a stored edge row wins.
	g, _ = guard.New(guard.DerivedParents{Store: setup(), Derive: derive}, 24*time.Hour, func() time.Time { return now })
	if _, err := g.Check(context.Background(), guard.Operation{ResourceKeys: []string{acct}, EdgeKey: "aws/1/iam/bogus/x", Duration: time.Hour}); !errors.Is(err, guard.ErrOwnershipUnknown) {
		t.Fatalf("underivable edge = %v", err)
	}
	stored := setup()
	stored.parents[absent] = []string{user}
	g, _ = guard.New(guard.DerivedParents{Store: stored, Derive: derive}, 24*time.Hour, func() time.Time { return now })
	if _, err := g.Check(context.Background(), op); !errors.Is(err, guard.ErrScopeMismatch) {
		t.Fatalf("stored parents must win: %v", err)
	}
}
