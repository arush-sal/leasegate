package oidc_test

import (
	"context"
	"testing"

	"github.com/arush-sal/leasegate/internal/auth/oidc"
	"github.com/arush-sal/leasegate/internal/auth/policy"
)

// A token that asserts admin group membership must not grant anything: the
// verifier says no, so the user is neither admin nor allowed.
func TestTokenGroupsClaimIgnoredEndToEnd(t *testing.T) {
	id, err := oidc.CompleteWithClaims(t, map[string]any{
		"email":  "mallory@example.com",
		"groups": []string{"admins@example.com", "eng@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := policy.New(policy.Config{
		AllowedDomains:    []string{"example.com"},
		AllowedConnectors: []string{"google"},
		AllowedGroups:     []string{"eng@example.com"},
		AdminGroups:       []string{"admins@example.com"},
	}, &policy.FakeGroupVerifier{Members: map[string]bool{}})
	if d := p.Evaluate(context.Background(), id); d.Allowed || d.Admin || d.Approver {
		t.Fatalf("groups claim must be ignored: %+v", d)
	}
}
