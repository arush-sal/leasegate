package oidc_test

import (
	"context"
	"net/url"
	"testing"

	"github.com/arush-sal/leasegate/internal/auth/oidc"
	"github.com/arush-sal/leasegate/internal/auth/policy"
)

// googleClaims is what accounts.google.com puts in an ID token: a numeric
// immutable sub, no federated_claims, hd only for Workspace accounts.
func googleClaims(email, hd string, verified bool) map[string]any {
	c := map[string]any{"sub": "107740123456789", "email": email, "email_verified": verified, "federated_claims": nil, "hd": nil}
	if hd != "" {
		c["hd"] = hd
	}
	return c
}

func googleMode(c *oidc.Config) {
	c.Scopes, c.HostedDomainHint = oidc.GoogleScopes, "example.com"
}

// End to end against a fake issuer: signed Google-shaped ID token -> oidc
// verification -> policy in google mode with the hosted-domain rules on (C3).
func TestGoogleModeLogin(t *testing.T) {
	pol := policy.New(policy.Config{
		GoogleDirect:   true,
		RequireHD:      true,
		AllowedDomains: []string{"example.com"},
		AllowedUsers:   []string{"alice@example.com", "ext@acme.com"},
	}, &policy.FakeGroupVerifier{})
	tests := []struct {
		name     string
		claims   map[string]any
		oidcErr  bool
		admitted bool
	}{
		{name: "hd allowed", claims: googleClaims("alice@example.com", "example.com", true), admitted: true},
		{name: "hd wrong", claims: googleClaims("alice@example.com", "evil.com", true)},
		{name: "no hd, allowlisted external email", claims: googleClaims("ext@acme.com", "", true), admitted: true},
		{name: "no hd, not allowlisted", claims: googleClaims("other@acme.com", "", true)},
		{name: "email_verified false", claims: googleClaims("alice@example.com", "example.com", false), oidcErr: true},
		{name: "domain-matching email without hd", claims: googleClaims("alice@example.com", "", true)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, authURL, err := oidc.CompleteWith(t, googleMode, tc.claims)
			if tc.oidcErr {
				if err == nil || id != nil {
					t.Fatalf("want oidc rejection, got id=%+v err=%v", id, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if id.Subject != "107740123456789" || id.Connector != "" || id.UpstreamSubject != "" {
				t.Fatalf("identity key must be the raw Google sub with no connector: %+v", id)
			}
			q := mustQuery(t, authURL)
			if q.Get("scope") != "openid email profile" || q.Get("hd") != "example.com" {
				t.Fatalf("authorize params scope=%q hd=%q", q.Get("scope"), q.Get("hd"))
			}
			if d := pol.Evaluate(context.Background(), id); d.Allowed != tc.admitted {
				t.Fatalf("admitted=%v (%s), want %v", d.Allowed, d.Reason, tc.admitted)
			}
		})
	}
}

// The hd authorize parameter is a UI hint only: a token whose hd differs
// from the hint is judged by policy on the signed claim alone.
func TestHostedDomainHintNotTrusted(t *testing.T) {
	id, _, err := oidc.CompleteWith(t, googleMode, googleClaims("alice@other.com", "other.com", true))
	if err != nil {
		t.Fatal(err)
	}
	if id.HostedDomain != "other.com" {
		t.Fatalf("hd must come from the token, got %q", id.HostedDomain)
	}
}

// Without a hint no hd parameter is sent (multi-domain or dex mode).
func TestNoHostedDomainHintByDefault(t *testing.T) {
	_, authURL, err := oidc.CompleteWith(t, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := mustQuery(t, authURL)
	if _, ok := q["hd"]; ok || q.Get("scope") != "openid email profile federated:id" {
		t.Fatalf("dex defaults changed: %s", authURL)
	}
}

func mustQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}
