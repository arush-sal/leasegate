package oidc

import (
	"context"
	"testing"
)

// CompleteWithClaims runs a full mock login whose ID token has extra merged
// over the default claims, for tests outside this package.
func CompleteWithClaims(t *testing.T, extra map[string]any) (*Identity, error) {
	t.Helper()
	id, _, err := CompleteWith(t, nil, extra)
	return id, err
}

// CompleteWith is CompleteWithClaims with a Config tweak; it also returns the
// authorize URL the client generated.
func CompleteWith(t *testing.T, mut func(*Config), extra map[string]any) (*Identity, string, error) {
	t.Helper()
	m := newMockIssuer(t)
	m.Extra = extra
	cfg := Config{Issuer: m.URL(), ClientID: "leasegate", ClientSecret: "s3cret", RedirectURL: "http://127.0.0.1:8080/auth/callback"}
	if mut != nil {
		mut(&cfg)
	}
	c, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ar, err := c.AuthStart()
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.Complete(context.Background(), ar, ar.State, m.Approve(ar.URL))
	return id, ar.URL, err
}
