package policy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/auth/oidc"
)

func id(email, hd string) *oidc.Identity {
	return &oidc.Identity{Subject: "s", Email: email, HostedDomain: hd}
}

func base() Config {
	return Config{
		AllowedDomains: []string{"example.com"},
		AllowedUsers:   []string{"alice@example.com"},
		AllowedGroups:  []string{"eng@example.com"},
		AdminUsers:     []string{"root@example.com"},
		AdminGroups:    []string{"admins@example.com"},
		ApproverGroups: []string{"approvers@example.com"},
		CacheTTL:       time.Minute,
		StaleGrace:     time.Hour,
	}
}

func TestEvaluate(t *testing.T) {
	errBoom := errors.New("directory api 503")
	tests := []struct {
		name        string
		cfg         func(*Config)
		id          *oidc.Identity
		members     map[string]bool // "group|email"
		verr        error
		allowed     bool
		admin, appr bool
	}{
		{name: "allowlisted user", id: id("alice@example.com", "example.com"), allowed: true},
		{name: "case-insensitive email", id: id("Alice@Example.COM", ""), allowed: true},
		{name: "hd not allowed", id: id("alice@example.com", "evil.com")},
		{name: "email domain not allowed", id: id("alice@evil.com", "")},
		{name: "hd allowed but email domain differs", id: id("alice@evil.com", "example.com")},
		{name: "require hd, absent", cfg: func(c *Config) { c.RequireHD = true }, id: id("alice@example.com", "")},
		{name: "require hd, present", cfg: func(c *Config) { c.RequireHD = true }, id: id("alice@example.com", "example.com"), allowed: true},
		{name: "not allowlisted, not in group", id: id("bob@example.com", "example.com")},
		{name: "member of requester group", id: id("bob@example.com", ""), members: map[string]bool{"eng@example.com|bob@example.com": true}, allowed: true},
		{name: "domain-only mode", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups = nil, nil }, id: id("bob@example.com", ""), allowed: true},
		{name: "admin by email allowlist (no verifier needed)", id: id("root@example.com", ""), verr: errBoom, allowed: true, admin: true},
		{name: "admin by verified group", id: id("bob@example.com", ""), members: map[string]bool{"admins@example.com|bob@example.com": true}, allowed: true, admin: true},
		{name: "approver by verified group", id: id("bob@example.com", ""), members: map[string]bool{"approvers@example.com|bob@example.com": true}, allowed: true, appr: true},
		{name: "verifier error: allowlisted user keeps basic login, no privilege", id: id("alice@example.com", ""), verr: errBoom, allowed: true},
		{name: "verifier error: group-only user, no cache -> deny", id: id("bob@example.com", ""), verr: errBoom},
		{name: "verifier error: admin group -> no admin", id: id("bob@example.com", ""), verr: errBoom},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			if tc.cfg != nil {
				tc.cfg(&cfg)
			}
			p := New(cfg, &FakeGroupVerifier{Members: tc.members, Err: tc.verr})
			d := p.Evaluate(context.Background(), tc.id)
			if d.Allowed != tc.allowed || d.Admin != tc.admin || d.Approver != tc.appr {
				t.Fatalf("got %+v, want allowed=%v admin=%v approver=%v", d, tc.allowed, tc.admin, tc.appr)
			}
			if !d.Allowed && (d.Admin || d.Approver) {
				t.Fatal("privileges without access")
			}
		})
	}
}

// The groups claim in the token is never consulted: Identity has no groups
// field, and a verifier that says "no" is final.
func TestTokenGroupsClaimIgnored(t *testing.T) {
	cfg := base()
	p := New(cfg, &FakeGroupVerifier{Members: map[string]bool{}}) // verifier: nobody is in any group
	// even if the ID token had claimed groups=[admins@example.com], Identity cannot carry it
	d := p.Evaluate(context.Background(), id("mallory@example.com", "example.com"))
	if d.Allowed || d.Admin {
		t.Fatalf("claim must be ignored: %+v", d)
	}
}

func TestPrivilegedNeverServedStale(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	cfg := base()
	cfg.Now = func() time.Time { return now }
	f := &FakeGroupVerifier{Members: map[string]bool{"admins@example.com|bob@example.com": true, "eng@example.com|bob@example.com": true}}
	p := New(cfg, f)
	ctx := context.Background()
	b := id("bob@example.com", "")
	if d := p.Evaluate(ctx, b); !d.Admin || !d.Allowed {
		t.Fatalf("setup: %+v", d)
	}
	p.isMember(ctx, "eng@example.com", "bob@example.com", true) // warm requester-group cache (admin short-circuits it)
	// directory goes down; within TTL cache still answers
	f.Err = errors.New("down")
	now = now.Add(30 * time.Second)
	if d := p.Evaluate(ctx, b); !d.Admin {
		t.Fatalf("fresh cache should serve: %+v", d)
	}
	// past TTL but within StaleGrace: basic login survives, admin does not
	now = now.Add(10 * time.Minute)
	d := p.Evaluate(ctx, b)
	if !d.Allowed || d.Admin {
		t.Fatalf("stale: want basic login only, got %+v", d)
	}
	// past StaleGrace: fully denied
	now = now.Add(2 * time.Hour)
	if d := p.Evaluate(ctx, b); d.Allowed || d.Admin {
		t.Fatalf("expired grace: %+v", d)
	}
}

func TestCacheAvoidsRepeatLookups(t *testing.T) {
	f := &FakeGroupVerifier{Members: map[string]bool{"eng@example.com|bob@example.com": true}}
	p := New(base(), f)
	for i := 0; i < 3; i++ {
		p.Evaluate(context.Background(), id("bob@example.com", ""))
	}
	if f.Calls["eng@example.com|bob@example.com"] != 1 {
		t.Fatalf("calls=%v", f.Calls)
	}
}

func TestRevocationVisibleAfterTTL(t *testing.T) {
	now := time.Unix(1, 0)
	cfg := base()
	cfg.Now = func() time.Time { return now }
	f := &FakeGroupVerifier{Members: map[string]bool{"admins@example.com|bob@example.com": true}}
	p := New(cfg, f)
	b := id("bob@example.com", "")
	if !p.Evaluate(context.Background(), b).Admin {
		t.Fatal("setup")
	}
	f.Members = map[string]bool{}
	now = now.Add(2 * time.Minute)
	if d := p.Evaluate(context.Background(), b); d.Admin || d.Allowed {
		t.Fatalf("revocation not honoured: %+v", d)
	}
}
