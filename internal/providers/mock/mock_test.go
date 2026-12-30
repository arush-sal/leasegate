package mock_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/mock"
)

var _ providers.Provider = (*mock.Provider)(nil)

func op(kind providers.OpKind, edge string) providers.Operation {
	return providers.Operation{ID: uuid.New(), Kind: kind, PrincipalID: "u1",
		Target:      providers.Target{Provider: domain.ProviderMock, EdgeKey: edge, PrincipalID: "u1"},
		Entitlement: domain.Entitlement{Kind: "repo", Permission: "read"}}
}

func TestApplyVerifyRevokeIdempotent(t *testing.T) {
	ctx := context.Background()
	p := mock.New("")
	o := op(providers.OpApply, "e1")
	if s, _ := p.Inspect(ctx, o.Target); s.Present {
		t.Fatal("edge present before apply")
	}
	for i, want := range []providers.Outcome{providers.OutcomeApplied, providers.OutcomeNoopAlreadyPresent} {
		r, err := p.Apply(ctx, o)
		if err != nil || r.Outcome != want {
			t.Fatalf("apply %d: %v %v, want %s", i, r, err, want)
		}
	}
	v, err := p.VerifyApply(ctx, o)
	if err != nil || !v.Present || !v.MatchesExpected || v.Observed.Hash == "" {
		t.Fatalf("verify apply %+v %v", v, err)
	}
	if _, err := p.Revoke(ctx, op(providers.OpRevoke, "e1")); err != nil {
		t.Fatal(err)
	}
	if v, _ := p.VerifyRevoke(ctx, o); v.Present {
		t.Fatal("still present after revoke")
	}
	if p.Calls("Apply") != 2 || p.Calls("Revoke") != 1 {
		t.Fatalf("calls apply=%d revoke=%d", p.Calls("Apply"), p.Calls("Revoke"))
	}
}

func TestHooks(t *testing.T) {
	ctx := context.Background()
	p := mock.New("")
	o := op(providers.OpApply, "e2")

	boom := errors.New("503")
	p.FailNext("Apply", boom)
	if _, err := p.Apply(ctx, o); !errors.Is(err, boom) {
		t.Fatalf("FailNext: %v", err)
	}
	var after int
	p.AfterApply = func(providers.Operation) { after++ }
	if _, err := p.Apply(ctx, o); err != nil || after != 1 {
		t.Fatalf("AfterApply: %v after=%d", err, after)
	}

	p.ReadbackLag(2)
	for range 2 {
		if v, _ := p.VerifyApply(ctx, o); v.Present {
			t.Fatal("lagged readback must still show the old (absent) state")
		}
	}
	if v, _ := p.VerifyApply(ctx, o); !v.Present {
		t.Fatal("lag must end")
	}

	before, _ := p.Inspect(ctx, o.Target)
	p.AttrDrift("e2")
	drifted, _ := p.Inspect(ctx, o.Target)
	if drifted.Hash == before.Hash {
		t.Fatal("AttrDrift must change the readback hash")
	}
	if v, _ := p.VerifyApply(ctx, o); v.MatchesExpected {
		t.Fatal("drifted edge must not match expected")
	}

	p.Outcome(providers.OutcomeInvited)
	inv := op(providers.OpApply, "e3")
	if r, err := p.Apply(ctx, inv); err != nil || r.Outcome != providers.OutcomeInvited || r.InvitationID == "" {
		t.Fatalf("invite: %+v %v", r, err)
	}
	if v, _ := p.VerifyApply(ctx, inv); v.Present {
		t.Fatal("unaccepted invite must not be present")
	}
	if err := p.Accept("e3"); err != nil {
		t.Fatal(err)
	}
	if err := p.Accept("e3"); !errors.Is(err, mock.ErrNoInvitation) {
		t.Fatalf("second accept: %v, want ErrNoInvitation", err)
	}
	if v, _ := p.VerifyApply(ctx, inv); !v.Present || !v.MatchesExpected || v.Observed.CreatedByOperation != inv.ID {
		t.Fatal("accepted invite must be present, attributed to the op that issued it")
	}

	p.Seed("e4", map[string]string{"permission": "admin"})
	if s, _ := p.Inspect(ctx, providers.Target{EdgeKey: "e4"}); !s.Present {
		t.Fatal("seeded edge must be present")
	}
}

// State persists through the JSON file so a killed worker process and the
// test share it (T-25).
func TestFileStateSharedAcrossInstances(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "mock.json")
	a := mock.New(path)
	a.Delay("Revoke", time.Millisecond) // persisted with the rest of the state
	a.AddResource("s", providers.Resource{Key: "mock/s/repo/r", Kind: "resource", Tags: map[string]string{"t": "v"}})
	if _, err := a.Apply(ctx, op(providers.OpApply, "e5")); err != nil {
		t.Fatal(err)
	}
	b := mock.New(path)
	if s, _ := b.Inspect(ctx, providers.Target{EdgeKey: "e5"}); !s.Present {
		t.Fatal("second instance does not see the first one's write")
	}
	if b.Calls("Apply") != 1 {
		t.Fatalf("apply count %d, want 1 across instances", b.Calls("Apply"))
	}
	rs, next, err := b.Discover(ctx, providers.Scope{Provider: domain.ProviderMock, ScopeKey: "s"}, "")
	if err != nil || next != "" || len(rs) != 1 || rs[0].Tags["t"] != "v" {
		t.Fatalf("discover %v %q %v", rs, next, err)
	}
}

// PageSize splits a scope's resources into chunks; the cursor resumes on another instance.
func TestDiscoverPages(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "mock.json")
	a := mock.New(path)
	a.PageSize = 2
	for i := range 5 {
		a.AddResource("s", providers.Resource{Key: fmt.Sprintf("mock/s/r%d", i), Kind: "resource"})
	}
	scope := providers.Scope{Provider: domain.ProviderMock, ScopeKey: "s"}
	var keys []string
	cursor, chunks := "", 0
	for {
		rs, next, err := a.Discover(ctx, scope, cursor)
		if err != nil || len(rs) > 2 {
			t.Fatalf("chunk %d: %d resources, %v", chunks, len(rs), err)
		}
		for _, r := range rs {
			keys = append(keys, r.Key)
		}
		chunks++
		if next == "" {
			break
		}
		cursor = next
		a = mock.New(path) // a fresh instance resumes from the cursor
		a.PageSize = 2
	}
	if chunks != 3 || len(keys) != 5 || keys[4] != "mock/s/r4" {
		t.Fatalf("%d chunks, keys %v", chunks, keys)
	}
	if all, err := providers.DiscoverAll(ctx, mock.New(path), scope); err != nil || len(all) != 5 {
		t.Fatalf("DiscoverAll %d %v", len(all), err)
	}
	if _, _, err := a.Discover(ctx, scope, "x"); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("bad cursor: %v, want permanent", err)
	}
}

func TestPlanCarriesApprovedHash(t *testing.T) {
	p := mock.New("")
	req := providers.ApprovedRequest{GrantID: uuid.New(), ApprovedDiffHash: "sha256:x",
		Target: providers.Target{EdgeKey: "e6", PrincipalID: "u1"}, Entitlement: domain.Entitlement{Kind: "repo", Permission: "read"}}
	pl, err := p.Plan(context.Background(), req, providers.ObservedState{})
	if err != nil || len(pl.Operations) != 1 || pl.Operations[0].ApprovedDiffHash != "sha256:x" || len(pl.Rollback) != 1 {
		t.Fatalf("plan %+v %v", pl, err)
	}
	ev, err := p.Preflight(context.Background(), pl)
	if err != nil || ev.Digest == "" || ev.Observed.Present {
		t.Fatalf("preflight %+v %v", ev, err)
	}
}

// Calls is read-only on the shared state file: a test polling it while a
// worker process writes must never save back a stale copy (lost update).
func TestCallsDoesNotRewriteSharedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mock.json")
	p := mock.New(path)
	p.Delay("Revoke", time.Second)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := p.Calls("Revoke"); n != 0 {
		t.Fatalf("Calls = %d", n)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("Calls rewrote the state file")
	}
}

// Delay("Inspect") returns the observation taken before the sleep, and
// AfterPreflight fires once Preflight has its evidence.
func TestInspectDelayAndAfterPreflight(t *testing.T) {
	ctx := context.Background()
	p := mock.New("")
	o := op(providers.OpApply, "e1")
	p.Delay("Inspect", 200*time.Millisecond)
	done := make(chan providers.ObservedState)
	read := make(chan struct{})
	p.AfterInspect = func() { close(read) }
	go func() { s, _ := p.Inspect(ctx, o.Target); done <- s }()
	<-read // the observation is taken; Inspect is now in its delay
	p.AfterInspect = nil
	p.Seed("e1", map[string]string{"permission": "read"})
	if s := <-done; s.Present {
		t.Fatal("delayed Inspect did not return the pre-sleep read")
	}
	fired := 0
	p.AfterPreflight = func() { fired++ }
	if _, err := p.Preflight(ctx, providers.Plan{Operations: []providers.Operation{o}}); err != nil || fired != 1 {
		t.Fatalf("AfterPreflight fired %d (%v)", fired, err)
	}
}

// Creation evidence names the Apply that created the edge, never a seeded
// one; CancelInvitation withdraws only the pending invitation, after which
// Accept creates no access.
func TestCreationEvidenceAndCancelInvitation(t *testing.T) {
	ctx := context.Background()
	p := mock.New("")
	a := op(providers.OpApply, "e1")
	if _, err := p.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	if o, _ := p.Inspect(ctx, a.Target); o.CreatedByOperation != a.ID {
		t.Fatalf("evidence %v, want %v", o.CreatedByOperation, a.ID)
	}
	p.Seed("e2", map[string]string{"permission": "read"})
	if o, _ := p.Inspect(ctx, providers.Target{EdgeKey: "e2"}); o.CreatedByOperation != uuid.Nil {
		t.Fatal("seeded edge carries creation evidence")
	}

	p.Outcome(providers.OutcomeInvited)
	inv := op(providers.OpApply, "e3")
	r, err := p.Apply(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if o, _ := p.Inspect(ctx, inv.Target); o.Present || o.Invitation != r.InvitationID || o.CreatedByOperation != inv.ID {
		t.Fatalf("pending invite readback %+v, want the invitation attributed to %v", o, inv.ID)
	}
	if c, err := p.CancelInvitation(ctx, inv, "inv-other"); err != nil || c.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatalf("cancel of another invitation: %+v %v", c, err)
	}
	if c, err := p.CancelInvitation(ctx, inv, r.InvitationID); err != nil || c.Outcome != providers.OutcomeApplied {
		t.Fatalf("cancel: %+v %v", c, err)
	}
	if o, _ := p.Inspect(ctx, inv.Target); o.Present || o.Invitation != "" || o.CreatedByOperation != uuid.Nil {
		t.Fatalf("cancelled invite readback %+v", o)
	}
	if err := p.Accept("e3"); !errors.Is(err, mock.ErrNoInvitation) {
		t.Fatalf("accept after cancel: %v", err)
	}
	if c, _ := p.CancelInvitation(ctx, inv, r.InvitationID); c.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatal("cancel not idempotent")
	}
	if c, _ := p.CancelInvitation(ctx, a, "inv-x"); c.Outcome != providers.OutcomeNoopAlreadyPresent {
		t.Fatal("cancel touched an edge")
	}
	if o, _ := p.Inspect(ctx, a.Target); !o.Present {
		t.Fatal("cancel removed an accepted edge")
	}
}
