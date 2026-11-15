package policy

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/auth/oidc"
)

func id(email, hd string) *oidc.Identity {
	return &oidc.Identity{Subject: "s", Email: email, HostedDomain: hd, Connector: "google"}
}

func conn(c string) *oidc.Identity {
	i := id("alice@example.com", "")
	i.Connector = c
	return i
}

func base() Config {
	return Config{
		AllowedDomains:    []string{"example.com"},
		AllowedConnectors: []string{"google"},
		AllowedUsers:      []string{"alice@example.com"},
		AllowedGroups:     []string{"eng@example.com"},
		AdminUsers:        []string{"root@example.com"},
		AdminGroups:       []string{"admins@example.com"},
		ApproverGroups:    []string{"approvers@example.com"},
		CacheTTL:          time.Minute,
		StaleGrace:        time.Hour,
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
		{name: "empty allowlists fail closed", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups = nil, nil }, id: id("bob@example.com", "")},
		{name: "domain-only mode needs explicit flag", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups, c.AllowAnyDomainUser = nil, nil, true }, id: id("bob@example.com", ""), allowed: true},
		{name: "flag ignored when allowlists set", cfg: func(c *Config) { c.AllowAnyDomainUser = true }, id: id("bob@example.com", "")},
		{name: "empty allowlists: admin by email still allowed", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups = nil, nil }, id: id("root@example.com", ""), allowed: true, admin: true},
		{name: "connector local denied", id: conn("local")},
		{name: "connector github denied", id: conn("github")},
		{name: "connector missing denied", id: conn("")},
		{name: "connector match is exact", id: conn("Google")},
		{name: "no allowed connectors configured: deny", cfg: func(c *Config) { c.AllowedConnectors = nil }, id: id("alice@example.com", "")},
		{name: "kelvin sign does not fold to k", cfg: func(c *Config) { c.AdminUsers = []string{"kate@example.com"} }, id: id("\u212aate@example.com", "")},
		{name: "long s does not fold to s", cfg: func(c *Config) { c.AllowedUsers = []string{"sam@example.com"} }, id: id("\u017fam@example.com", "")},
		{name: "non-ascii domain does not fold", cfg: func(c *Config) {
			c.AllowedDomains = []string{"korp.io"}
			c.AllowAnyDomainUser = true
			c.AllowedUsers, c.AllowedGroups = nil, nil
		}, id: id("ops@\u212aorp.io", "")},
		{name: "non-ascii hd does not fold", cfg: func(c *Config) { c.AllowedDomains = []string{"korp.io"}; c.AllowedUsers = []string{"ops@korp.io"} }, id: id("ops@korp.io", "\u212aorp.io")},
		{name: "trailing dot domain rejected", id: id("alice@example.com.", "")},
		{name: "surrounding whitespace rejected", id: id(" alice@example.com", "")},
		{name: "config entries normalized", cfg: func(c *Config) { c.AllowedUsers = []string{" Alice@EXAMPLE.com "} }, id: id("alice@example.com", ""), allowed: true},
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

// Identity must not grow a field that could carry token-asserted groups or
// roles; the end-to-end check with a real groups claim is in package oidc.
func TestIdentityCarriesNoGroups(t *testing.T) {
	ty := reflect.TypeOf(oidc.Identity{})
	for i := 0; i < ty.NumField(); i++ {
		if f := ty.Field(i); f.Type.Kind() != reflect.String {
			t.Fatalf("oidc.Identity.%s is %s; only string fields expected (no groups/roles)", f.Name, f.Type)
		}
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
	// Decision.Groups feeds OPA authorization: stale memberships are never listed.
	if len(d.Groups) != 0 {
		t.Fatalf("stale groups served to authz: %v", d.Groups)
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

func TestPrivilegedOnlyIsNotRequester(t *testing.T) {
	cfg := Config{AllowedDomains: []string{"example.com"}, AllowedConnectors: []string{"google"},
		AllowedUsers: []string{"alice@example.com"}, AuditorUsers: []string{"aud@example.com"},
		ApproverUsers: []string{"app@example.com"}, AdminUsers: []string{"root@example.com"}}
	p := New(cfg, &FakeGroupVerifier{})
	for email, want := range map[string]bool{"alice@example.com": true, "aud@example.com": false, "app@example.com": false, "root@example.com": false} {
		d := p.Evaluate(context.Background(), &oidc.Identity{Subject: "s-" + email, Email: email, Connector: "google"})
		if !d.Allowed || d.Requester != want {
			t.Errorf("%s: %+v, want allowed requester=%v", email, d, want)
		}
	}
}

// Codex P1 #4: Decision.VerifiedAt is the oldest directory answer behind the
// decision. A cache hit keeps its original lookup time (and does not refresh
// the entry); a decision with no group lookup is verified at evaluation time.
func TestVerifiedAtIsOldestDirectoryAnswer(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	now := t0
	cfg := base()
	cfg.Now = func() time.Time { return now }
	f := &FakeGroupVerifier{Members: map[string]bool{"admins@example.com|bob@example.com": true, "eng@example.com|bob@example.com": true}}
	p := New(cfg, f)
	ctx := context.Background()
	b := id("bob@example.com", "")
	if d := p.Evaluate(ctx, b); !d.Admin || !d.VerifiedAt.Equal(t0) {
		t.Fatalf("fresh lookup: %+v", d)
	}
	now = t0.Add(59 * time.Second)
	if d := p.Evaluate(ctx, b); !d.Admin || !d.VerifiedAt.Equal(t0) {
		t.Fatalf("cache hit must keep the t0 lookup time: %+v", d)
	}
	now = t0.Add(61 * time.Second) // the cache hit above did not extend the entry
	f.Members["admins@example.com|bob@example.com"] = false
	if d := p.Evaluate(ctx, b); d.Admin || !d.VerifiedAt.Equal(now) {
		t.Fatalf("expired entry must be looked up again: %+v", d)
	}
	if d := p.Evaluate(ctx, id("root@example.com", "")); !d.Admin || !d.VerifiedAt.Equal(now) {
		t.Fatalf("email-only decision: %+v", d)
	}
}
