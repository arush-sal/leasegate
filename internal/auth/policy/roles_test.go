package policy

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestAuditorSelfApproverAndGroups(t *testing.T) {
	cfg := base()
	cfg.AuditorUsers = []string{"aud@example.com"}
	cfg.AuditorGroups = []string{"auditors@example.com"}
	cfg.SelfApproveUsers = []string{"alice@example.com"}
	gv := &FakeGroupVerifier{Members: map[string]bool{
		"auditors@example.com|carol@example.com": true,
		"eng@example.com|carol@example.com":      true,
		"admins@example.com|carol@example.com":   false,
	}}
	p := New(cfg, gv)

	d := p.Evaluate(context.Background(), id("aud@example.com", ""))
	if !d.Allowed || !d.Auditor || d.Admin || d.SelfApprover {
		t.Errorf("auditor by email: %+v", d)
	}
	d = p.Evaluate(context.Background(), id("alice@example.com", ""))
	if !d.Allowed || !d.SelfApprover || d.Auditor {
		t.Errorf("self approver: %+v", d)
	}
	d = p.Evaluate(context.Background(), id("carol@example.com", ""))
	if !d.Allowed || !d.Auditor {
		t.Errorf("auditor by group: %+v", d)
	}
	want := []string{"group:auditors@example.com", "group:eng@example.com"}
	got := slices.Clone(d.Groups)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("Groups = %v, want %v (verified memberships only)", got, want)
	}
}

func TestSelfApproveAloneDoesNotAllowLogin(t *testing.T) {
	cfg := base()
	cfg.SelfApproveUsers = []string{"zed@example.com"}
	d := New(cfg, &FakeGroupVerifier{}).Evaluate(context.Background(), id("zed@example.com", ""))
	if d.Allowed || d.SelfApprover {
		t.Errorf("self_approve without login right must not allow: %+v", d)
	}
}

func TestAuditorByGroupFailsClosedOnDirectoryError(t *testing.T) {
	cfg := base()
	cfg.AuditorGroups = []string{"auditors@example.com"}
	now := time.Now()
	gv := &FakeGroupVerifier{Members: map[string]bool{"auditors@example.com|alice@example.com": true}}
	cfg.Now = func() time.Time { return now }
	p := New(cfg, gv)
	if d := p.Evaluate(context.Background(), id("alice@example.com", "")); !d.Auditor {
		t.Fatalf("warm: %+v", d)
	}
	now = now.Add(2 * time.Minute) // past CacheTTL
	gv.Err = errors.New("503")
	d := p.Evaluate(context.Background(), id("alice@example.com", ""))
	if d.Auditor || !d.Allowed {
		t.Errorf("auditor must drop, requester survive: %+v", d)
	}
}
