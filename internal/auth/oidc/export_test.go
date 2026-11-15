package oidc

import (
	"context"
	"testing"
)

// CompleteWithClaims runs a full mock login whose ID token has extra merged
// over the default claims, for tests outside this package.
func CompleteWithClaims(t *testing.T, extra map[string]any) (*Identity, error) {
	t.Helper()
	m := newMockIssuer(t)
	m.Extra = extra
	c := newClient(t, m)
	ar, err := c.AuthStart()
	if err != nil {
		t.Fatal(err)
	}
	return c.Complete(context.Background(), ar, ar.State, m.Approve(ar.URL))
}
