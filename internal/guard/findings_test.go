package guard_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/guard"
)

func TestFindingsNameBlockingParents(t *testing.T) {
	const acct, user, gone = "aws/111122223333", "aws/111122223333/iam/user/bob", "aws/111122223333/iam/role/x"
	s := store()
	s.evidence[acct] = fresh(guard.Unknown) // discovered, no MANAGEABLE selection
	s.evidence[user] = fresh(guard.ProtectedTerraform)
	stale := fresh(guard.ConfirmedNonTerraform)
	stale.VerifiedAt = now.Add(-48 * 3600 * 1e9)
	s.evidence[gone] = stale
	s.parents[edge] = []string{acct, user, gone, "aws/111122223333/iam/policy/never-discovered"}
	_, err := newGuard(t, s).Check(context.Background(), guard.Operation{
		ResourceKeys: s.parents[edge], EdgeKey: edge, Duration: 3600 * 1e9})
	if err == nil {
		t.Fatal("want denial")
	}
	got := map[string]guard.FindingReason{}
	for _, f := range guard.Findings(err) {
		got[f.Key] = f.Reason
	}
	want := map[string]guard.FindingReason{
		acct: guard.ReasonNoSelection, user: guard.ReasonProtected, gone: guard.ReasonStale,
		"aws/111122223333/iam/policy/never-discovered": guard.ReasonNotDiscovered,
	}
	for k, r := range want {
		if got[k] != r {
			t.Errorf("%s: got %q want %q (all %v)", k, got[k], r, got)
		}
	}
	d := guard.Detail(err)
	if !strings.Contains(d, "parent "+acct+" has no MANAGEABLE selection") {
		t.Errorf("detail %q", d)
	}
	if guard.Detail(errors.New("x")) != "" || guard.Detail(nil) != "" {
		t.Error("detail for non-guard errors must be empty")
	}
}

func TestDetailBoundsAndWraps(t *testing.T) {
	s := store()
	keys := []string{}
	for _, k := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		keys = append(keys, "aws/111122223333/iam/user/"+k)
	}
	s.parents[edge] = keys
	_, err := newGuard(t, s).Check(context.Background(), guard.Operation{ResourceKeys: keys, EdgeKey: edge, Duration: 3600 * 1e9})
	d := guard.Detail(errors.Join(errors.New("other"), err))
	if n := strings.Count(d, "parent "); n != 3 || !strings.Contains(d, "and 4 more") {
		t.Fatalf("want 3 named + count, got %q", d)
	}
}
