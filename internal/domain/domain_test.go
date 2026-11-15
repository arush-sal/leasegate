package domain_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
)

var actors = []domain.ActorKind{domain.ActorUser, domain.ActorAdmin, domain.ActorWorker, domain.ActorSystem}

func TestRequestTransitionTable(t *testing.T) {
	want := map[[2]string]domain.RequestState{
		{"DRAFT", "submit"}:             domain.RequestPendingApproval,
		{"DRAFT", "cancel"}:             domain.RequestCancelled,
		{"PENDING_APPROVAL", "approve"}: domain.RequestApproved,
		{"PENDING_APPROVAL", "reject"}:  domain.RequestRejected,
		{"PENDING_APPROVAL", "cancel"}:  domain.RequestCancelled,
		{"PENDING_APPROVAL", "timeout"}: domain.RequestTimedOut,
		{"APPROVED", "cancel"}:          domain.RequestCancelled,
		{"APPROVED", "block"}:           domain.RequestBlocked,
	}
	exhaustive(t, domain.RequestStates, domain.RequestTransitions, want, domain.NextRequest)
}

func TestGrantTransitionTable(t *testing.T) {
	w := map[[2]string]domain.GrantState{
		{"PLANNED", "preflight"}:             domain.GrantPreflight,
		{"PREFLIGHT", "pass"}:                domain.GrantProvisioning,
		{"PREFLIGHT", "share"}:               domain.GrantVerifying,
		{"PREFLIGHT", "block"}:               domain.GrantBlocked,
		{"PROVISIONING", "applied"}:          domain.GrantVerifying,
		{"PROVISIONING", "invited"}:          domain.GrantInvited,
		{"PROVISIONING", "block"}:            domain.GrantBlocked,
		{"INVITED", "accepted"}:              domain.GrantVerifying,
		{"INVITED", "rollback"}:              domain.GrantRevoking,
		{"VERIFYING", "verified"}:            domain.GrantActive,
		{"VERIFYING", "rollback"}:            domain.GrantRevoking,
		{"ACTIVE", "expire"}:                 domain.GrantExpired,
		{"ACTIVE", "revoke"}:                 domain.GrantRevoking,
		{"EXPIRED", "revoke"}:                domain.GrantRevoking,
		{"REVOKING", "revoke_sent"}:          domain.GrantVerifyRevoke,
		{"REVOKE_OVERDUE", "revoke_sent"}:    domain.GrantVerifyRevoke,
		{"REVOKING", "release_shared"}:       domain.GrantReleased,
		{"REVOKE_OVERDUE", "release_shared"}: domain.GrantReleased,
		{"VERIFY_REVOKE", "revoke_verified"}: domain.GrantRevoked,
		{"VERIFY_REVOKE", "retry"}:           domain.GrantRevoking,
		{"REVOKE_OVERDUE", "retry"}:          domain.GrantRevoking,
		{"PLANNED", "cancel"}:                domain.GrantCancelled,
		{"PREFLIGHT", "cancel"}:              domain.GrantCancelled,
		{"BLOCKED", "cancel"}:                domain.GrantCancelled,
		{"BLOCKED", "admin_retry"}:           domain.GrantPreflight,
	}
	for _, s := range []string{"ACTIVE", "EXPIRED", "REVOKING", "VERIFY_REVOKE"} {
		w[[2]string{s, "overdue"}] = domain.GrantRevokeOverdue
	}
	exhaustive(t, domain.GrantStates, domain.GrantTransitions, w, domain.NextGrant)
}

// exhaustive checks every (state, event, actor) triple: listed edges succeed
// only for their By actors; everything else is ErrIllegalTransition.
func exhaustive[S ~string](t *testing.T, states []S, table []domain.Transition[S], want map[[2]string]S,
	next func(S, domain.Event, domain.ActorKind) (S, error)) {
	t.Helper()
	if len(table) != len(want) {
		t.Fatalf("table has %d edges, want %d", len(table), len(want))
	}
	by := map[[2]string][]domain.ActorKind{}
	for _, tr := range table {
		k := [2]string{string(tr.From), string(tr.Event)}
		if _, dup := by[k]; dup {
			t.Fatalf("duplicate edge %v", k)
		}
		if len(tr.By) == 0 {
			t.Fatalf("edge %v has no actors", k)
		}
		by[k] = tr.By
	}
	for _, from := range states {
		for _, ev := range domain.Events {
			for _, a := range actors {
				k := [2]string{string(from), string(ev)}
				got, err := next(from, ev, a)
				to, listed := want[k]
				if listed && slices.Contains(by[k], a) {
					if err != nil || got != to {
						t.Errorf("%v by %s = %q, %v; want %q", k, a, got, err, to)
					}
					continue
				}
				if !errors.Is(err, domain.ErrIllegalTransition) || got != "" {
					t.Errorf("%v by %s = %q, %v; want ErrIllegalTransition", k, a, got, err)
				}
			}
		}
	}
}

func TestTransitionActors(t *testing.T) {
	cases := []struct {
		from domain.GrantState
		ev   domain.Event
		ok   []domain.ActorKind
	}{
		{domain.GrantPlanned, domain.EventPreflight, []domain.ActorKind{domain.ActorWorker}},
		{domain.GrantActive, domain.EventExpire, []domain.ActorKind{domain.ActorSystem}},
		{domain.GrantActive, domain.EventRevoke, []domain.ActorKind{domain.ActorUser, domain.ActorAdmin, domain.ActorWorker}},
		{domain.GrantBlocked, domain.EventAdminRetry, []domain.ActorKind{domain.ActorAdmin}},
		{domain.GrantRevokeOverdue, domain.EventRetry, []domain.ActorKind{domain.ActorAdmin, domain.ActorWorker}},
		{domain.GrantVerifyRevoke, domain.EventRevokeVerified, []domain.ActorKind{domain.ActorWorker}},
	}
	for _, c := range cases {
		for _, a := range actors {
			_, err := domain.NextGrant(c.from, c.ev, a)
			if (err == nil) != slices.Contains(c.ok, a) {
				t.Errorf("%s-%s by %s: err=%v", c.from, c.ev, a, err)
			}
		}
	}
	if _, err := domain.NextRequest(domain.RequestPendingApproval, domain.EventTimeout, domain.ActorUser); !errors.Is(err, domain.ErrIllegalTransition) {
		t.Errorf("user timeout: %v", err)
	}
}

func TestStatePredicates(t *testing.T) {
	terminal := []domain.GrantState{domain.GrantRevoked, domain.GrantReleased, domain.GrantCancelled}
	watched := []domain.GrantState{domain.GrantActive, domain.GrantExpired, domain.GrantRevoking, domain.GrantVerifyRevoke}
	for _, s := range domain.GrantStates {
		if s.Terminal() != slices.Contains(terminal, s) {
			t.Errorf("%s.Terminal() = %v", s, s.Terminal())
		}
		if s.OverdueWatched() != slices.Contains(watched, s) {
			t.Errorf("%s.OverdueWatched() = %v", s, s.OverdueWatched())
		}
		// Terminal states have no outgoing edges.
		for _, tr := range domain.GrantTransitions {
			if s.Terminal() && tr.From == s {
				t.Errorf("terminal %s has edge %s", s, tr.Event)
			}
		}
	}
}

func TestApprovedDiffHash(t *testing.T) {
	ben := uuid.MustParse("0195d1a0-0000-7000-8000-000000000001")
	s := domain.Scope{
		Provider: domain.ProviderGitHub, EdgeKey: "github/1/repo/2/collab/3",
		ResourceKeys: []string{"github/1/repo/2", "github/1/user/3"},
		Entitlement:  domain.Entitlement{Kind: "repository_collaborator", Permission: "read"}, BeneficiaryID: ben,
	}
	h := domain.ApprovedDiffHash(s, 3600)
	if !strings.HasPrefix(h, "sha256:") || len(h) != len("sha256:")+64 {
		t.Fatalf("hash format %q", h)
	}
	// Golden: adding optional entitlement fields (Phase 2 IAM) must not change existing scope hashes.
	if h != "sha256:0ab6d14de0e7213a93a97cb6a42983060984dcaf63de074375dcacbcd8176fc0" {
		t.Errorf("scope hash changed for an existing scope: %s", h)
	}
	r := s
	r.ResourceKeys = []string{"github/1/user/3", "github/1/repo/2"}
	if got := domain.ApprovedDiffHash(r, 3600); got != h {
		t.Errorf("hash depends on resource key order: %s != %s", got, h)
	}
	if !slices.Equal(r.ResourceKeys, []string{"github/1/user/3", "github/1/repo/2"}) {
		t.Error("ApprovedDiffHash mutated its input")
	}
	mut := []func(*domain.Scope){
		func(x *domain.Scope) { x.Provider = domain.ProviderAWS },
		func(x *domain.Scope) { x.EdgeKey += "x" },
		func(x *domain.Scope) { x.ResourceKeys = x.ResourceKeys[:1] },
		func(x *domain.Scope) { x.Entitlement.Permission = "write" },
		func(x *domain.Scope) { x.Entitlement.Kind = "team" },
		func(x *domain.Scope) { x.BeneficiaryID = uuid.Nil },
		func(x *domain.Scope) { x.Entitlement.IAM = &domain.IAMEntitlement{PolicyDocument: "{}"} },
		func(x *domain.Scope) {
			x.Entitlement.IAM = &domain.IAMEntitlement{RequestedActions: []string{"s3:GetObject"}}
		},
	}
	for i, m := range mut {
		c := s
		c.ResourceKeys = slices.Clone(s.ResourceKeys)
		m(&c)
		if domain.ApprovedDiffHash(c, 3600) == h {
			t.Errorf("mutation %d did not change the hash", i)
		}
	}
	if domain.ApprovedDiffHash(s, 3601) == h {
		t.Error("duration not in hash")
	}
}

func TestEnumsAreUniqueAndUpperSnake(t *testing.T) {
	check := func(name string, vals []string) {
		seen := map[string]bool{}
		for _, v := range vals {
			if v == "" || seen[v] {
				t.Errorf("%s: empty or duplicate %q", name, v)
			}
			seen[v] = true
		}
	}
	check("request", strs(domain.RequestStates))
	check("grant", strs(domain.GrantStates))
	check("reason", strs(domain.ReasonCodes))
	check("error", strs(domain.ErrorCodes))
	check("role", strs(domain.Roles))
	check("event", strs(domain.Events))
	for _, r := range []string{"POLICY_DENIED", "PROTECTED_TERRAFORM", "OWNERSHIP_UNKNOWN", "EVIDENCE_STALE",
		"REVOKE_PERMANENT_FAILURE", "REVOKE_GUARD_DENIED", "AMBIGUOUS_OWNERSHIP", "RELEASED_SHARED", "WAITING_ADMIN"} {
		if !slices.Contains(strs(domain.ReasonCodes), r) {
			t.Errorf("missing reason %s", r)
		}
	}
	for _, e := range []string{"NOT_AUTHORIZED", "CONCURRENT_STATE_CHANGED", "OUT_OF_SCOPE", "INVALID_REQUEST",
		"NOT_FOUND", "RATE_LIMITED", "IDEMPOTENCY_CONFLICT"} {
		if !slices.Contains(strs(domain.ErrorCodes), e) {
			t.Errorf("missing error code %s", e)
		}
	}
}

func strs[S ~string](v []S) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = string(s)
	}
	return out
}
