package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newClient(t *testing.T, m *mockIssuer) *Client {
	t.Helper()
	c, err := New(context.Background(), Config{
		Issuer: m.URL(), ClientID: "leasegate", ClientSecret: "s3cret",
		RedirectURL: "http://127.0.0.1:8080/auth/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sp(s string) *string { return &s }

func TestComplete(t *testing.T) {
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	tests := []struct {
		name    string
		setup   func(m *mockIssuer)
		state   string // "" = use the real state
		wantErr string // substring; "" = success
	}{
		{name: "valid"},
		{name: "wrong issuer", setup: func(m *mockIssuer) { m.IssClaim = "https://evil.example" }, wantErr: "different provider"},
		{name: "wrong audience", setup: func(m *mockIssuer) { m.AudClaim = "other-client" }, wantErr: "audience"},
		{name: "expired", setup: func(m *mockIssuer) { m.Exp = -time.Hour }, wantErr: "expired"},
		{name: "bad signature", setup: func(m *mockIssuer) { m.SignKey = otherKey }, wantErr: "signature"},
		{name: "nonce mismatch", setup: func(m *mockIssuer) { m.NonceOver = sp("attacker") }, wantErr: "nonce"},
		{name: "state mismatch", state: "forged", wantErr: "state"},
		{name: "email_verified false", setup: func(m *mockIssuer) { m.Extra = map[string]any{"email_verified": false} }, wantErr: "email_verified"},
		{name: "email_verified missing", setup: func(m *mockIssuer) { m.Extra = map[string]any{"email_verified": nil} }, wantErr: "email_verified"},
		{name: "email missing", setup: func(m *mockIssuer) { m.Extra = map[string]any{"email": nil} }, wantErr: "email"},
		{name: "sub missing", setup: func(m *mockIssuer) { m.Extra = map[string]any{"sub": nil} }, wantErr: "sub"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockIssuer(t)
			if tc.setup != nil {
				tc.setup(m)
			}
			c := newClient(t, m)
			ar, err := c.AuthStart()
			if err != nil {
				t.Fatal(err)
			}
			code := m.Approve(ar.URL)
			state := ar.State
			if tc.state != "" {
				state = tc.state
			}
			id, err := c.Complete(context.Background(), ar, state, code)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v (id=%v)", tc.wantErr, err, id)
				}
				if id != nil {
					t.Fatal("identity must be nil on error")
				}
				if Class(err) == "oidc: unclassified" {
					t.Fatalf("error has no fixed log class: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if id.Subject != "dex-sub-abc" || id.Email != "alice@example.com" ||
				id.Connector != "google" || id.UpstreamSubject != "1234567890" || id.HostedDomain != "" {
				t.Fatalf("unexpected identity %+v", id)
			}
		})
	}
}

func TestHostedDomainClaimPassedThrough(t *testing.T) {
	m := newMockIssuer(t)
	m.Extra = map[string]any{"hd": "example.com"}
	c := newClient(t, m)
	ar, _ := c.AuthStart()
	id, err := c.Complete(context.Background(), ar, ar.State, m.Approve(ar.URL))
	if err != nil || id.HostedDomain != "example.com" {
		t.Fatalf("id=%+v err=%v", id, err)
	}
}

func TestPKCEVerifierSentOnExchange(t *testing.T) {
	m := newMockIssuer(t)
	c := newClient(t, m)
	ar, _ := c.AuthStart()
	if _, err := c.Complete(context.Background(), ar, ar.State, m.Approve(ar.URL)); err != nil {
		t.Fatal(err)
	}
	if got := m.LastForm.Get("code_verifier"); got == "" || got != ar.Verifier || len(got) < 43 {
		t.Fatalf("code_verifier = %q, want %q (>=43 chars)", got, ar.Verifier)
	}
	if m.LastForm.Get("grant_type") != "authorization_code" {
		t.Fatalf("grant_type = %q", m.LastForm.Get("grant_type"))
	}
}

func TestAuthStartParams(t *testing.T) {
	m := newMockIssuer(t)
	c := newClient(t, m)
	a, _ := c.AuthStart()
	b, _ := c.AuthStart()
	if a.State == b.State || a.Nonce == b.Nonce || a.Verifier == b.Verifier {
		t.Fatal("state/nonce/verifier must be random per request")
	}
	u, _ := url.Parse(a.URL)
	q := u.Query()
	if q.Get("client_id") != "leasegate" || q.Get("redirect_uri") == "" || !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("bad authorize url %s", a.URL)
	}
}

func TestDiscoveryIssuerMismatch(t *testing.T) {
	m := newMockIssuer(t)
	_, err := New(context.Background(), Config{Issuer: m.URL() + "/", ClientID: "x", ClientSecret: "y", RedirectURL: "http://127.0.0.1/cb"})
	if err == nil {
		t.Fatal("discovery with non-matching issuer string must fail")
	}
}

// A missing or partially stored AuthRequest must never turn the state, nonce
// or PKCE checks into empty-string comparisons that pass.
func TestCompleteRejectsIncompleteAuthRequest(t *testing.T) {
	tests := []struct {
		name  string
		mut   func(ar *AuthRequest, m *mockIssuer)
		state func(ar AuthRequest) string
	}{
		{name: "zero AuthRequest, empty state", mut: func(ar *AuthRequest, _ *mockIssuer) { *ar = AuthRequest{} }, state: func(AuthRequest) string { return "" }},
		{name: "empty stored state, empty callback state", mut: func(ar *AuthRequest, _ *mockIssuer) { ar.State = "" }, state: func(AuthRequest) string { return "" }},
		{name: "empty nonce, token without nonce", mut: func(ar *AuthRequest, m *mockIssuer) { ar.Nonce = ""; m.NonceOver = sp("") }},
		{name: "empty verifier", mut: func(ar *AuthRequest, _ *mockIssuer) { ar.Verifier = "" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockIssuer(t)
			c := newClient(t, m)
			ar, err := c.AuthStart()
			if err != nil {
				t.Fatal(err)
			}
			code := m.Approve(ar.URL)
			tc.mut(&ar, m)
			state := ar.State
			if tc.state != nil {
				state = tc.state(ar)
			}
			id, err := c.Complete(context.Background(), ar, state, code)
			if err == nil || !strings.Contains(err.Error(), "incomplete auth request") || id != nil {
				t.Fatalf("want incomplete auth request error, got id=%v err=%v", id, err)
			}
			if m.LastForm != nil {
				t.Fatal("must reject before contacting the token endpoint")
			}
		})
	}
}

func TestIssuerAccessor(t *testing.T) {
	m := newMockIssuer(t)
	if c := newClient(t, m); c.Issuer() != m.URL() {
		t.Errorf("Issuer() = %q", c.Issuer())
	}
}
