package policy

import (
	"context"
	"testing"

	"github.com/arush-sal/leasegate/internal/auth/oidc"
)

// Direct Google login with the hosted-domain rules on (the google-mode
// default): no Dex connector; the signed hd claim is the only domain proof,
// and accounts without hd need an exact AllowedUsers entry.
func TestEvaluateGoogleDirect(t *testing.T) {
	g := func(email, hd string) *oidc.Identity {
		return &oidc.Identity{Subject: "1077", Email: email, HostedDomain: hd}
	}
	tests := []struct {
		name    string
		cfg     func(*Config)
		id      *oidc.Identity
		members map[string]bool
		allowed bool
		admin   bool
	}{
		{name: "hd allowed, allowlisted, no connector", id: g("alice@example.com", "example.com"), allowed: true},
		{name: "hd allowed, requester group", id: g("bob@example.com", "example.com"), members: map[string]bool{"eng@example.com|bob@example.com": true}, allowed: true},
		{name: "hd allowed, domain-only mode", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups, c.AllowAnyDomainUser = nil, nil, true }, id: g("bob@example.com", "example.com"), allowed: true},
		{name: "hd wrong", id: g("alice@example.com", "evil.com")},
		{name: "hd allowed, email domain differs", id: g("alice@evil.com", "example.com")},
		{name: "hd allowed, not allowlisted", id: g("bob@example.com", "example.com")},
		{name: "no hd, allowlisted external email", cfg: func(c *Config) { c.AllowedUsers = append(c.AllowedUsers, "Ext@Acme.com") }, id: g("ext@acme.com", ""), allowed: true},
		{name: "no hd, allowlisted external admin", cfg: func(c *Config) { c.AllowedUsers, c.AdminUsers = []string{"ext@acme.com"}, []string{"ext@acme.com"} }, id: g("ext@acme.com", ""), allowed: true, admin: true},
		{name: "no hd, external not allowlisted", id: g("ext@acme.com", "")},
		{name: "no hd, external admin by email only", cfg: func(c *Config) { c.AdminUsers = []string{"ext@acme.com"} }, id: g("ext@acme.com", "")},
		{name: "no hd, external in requester group", id: g("ext@acme.com", ""), members: map[string]bool{"eng@example.com|ext@acme.com": true}},
		{name: "no hd, external with domain-only mode", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups, c.AllowAnyDomainUser = nil, nil, true }, id: g("ext@acme.com", "")},
		{name: "no hd, allowed-domain email even if allowlisted", id: g("alice@example.com", "")},
		{name: "no hd, allowed-domain admin email", id: g("root@example.com", "")},
		{name: "no hd, allowed-domain email in domain-only mode", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups, c.AllowAnyDomainUser = nil, nil, true }, id: g("bob@example.com", "")},
		{name: "no hd, allowed-domain email in requester group", id: g("bob@example.com", ""), members: map[string]bool{"eng@example.com|bob@example.com": true}},
		{name: "malformed hd", id: g("alice@example.com", "Kexample.com")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			cfg.AllowedConnectors, cfg.GoogleDirect, cfg.RequireHD = nil, true, true
			if tc.cfg != nil {
				tc.cfg(&cfg)
			}
			d := New(cfg, &FakeGroupVerifier{Members: tc.members}).Evaluate(context.Background(), tc.id)
			if d.Allowed != tc.allowed || d.Admin != tc.admin {
				t.Fatalf("got %+v, want allowed=%v admin=%v", d, tc.allowed, tc.admin)
			}
		})
	}
}

// In dex mode a token without a connector stays denied (the pin is not relaxed).
func TestDexModeStillPinsConnector(t *testing.T) {
	if d := New(base(), &FakeGroupVerifier{}).Evaluate(context.Background(), &oidc.Identity{Subject: "s", Email: "alice@example.com", HostedDomain: "example.com"}); d.Allowed {
		t.Fatalf("dex mode admitted a connector-less identity: %+v", d)
	}
}

// The hosted-domain rules are a toggle (LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN)
// independent of the mode: off, the plain email-domain checks apply; on, they
// apply behind a Dex connector too.
func TestRequireHDToggle(t *testing.T) {
	ext := func(c *Config) { c.AllowedUsers = append(c.AllowedUsers, "ext@acme.com") }
	tests := []struct {
		name            string
		google, require bool
		connector       string
		id              *oidc.Identity
		allowed         bool
	}{
		{name: "google, off: allowed-domain email without hd", google: true, id: &oidc.Identity{Subject: "s", Email: "alice@example.com"}, allowed: true},
		{name: "google, off: external email without hd", google: true, id: &oidc.Identity{Subject: "s", Email: "ext@acme.com"}},
		{name: "google, off: hd still checked when present", google: true, id: &oidc.Identity{Subject: "s", Email: "alice@example.com", HostedDomain: "evil.com"}},
		{name: "google, on: allowed-domain email without hd", google: true, require: true, id: &oidc.Identity{Subject: "s", Email: "alice@example.com"}},
		{name: "google, on: external allowlisted without hd", google: true, require: true, id: &oidc.Identity{Subject: "s", Email: "ext@acme.com"}, allowed: true},
		{name: "dex, off: allowed-domain email without hd", id: &oidc.Identity{Subject: "s", Email: "alice@example.com", Connector: "google"}, allowed: true},
		{name: "dex, off: external email without hd", id: &oidc.Identity{Subject: "s", Email: "ext@acme.com", Connector: "google"}},
		{name: "dex, on: allowed-domain email without hd", require: true, id: &oidc.Identity{Subject: "s", Email: "alice@example.com", Connector: "google"}},
		{name: "dex, on: hd allowed", require: true, id: &oidc.Identity{Subject: "s", Email: "alice@example.com", HostedDomain: "example.com", Connector: "google"}, allowed: true},
		{name: "dex, on: external allowlisted without hd", require: true, id: &oidc.Identity{Subject: "s", Email: "ext@acme.com", Connector: "google"}, allowed: true},
		{name: "dex, on: connector still pinned", require: true, id: &oidc.Identity{Subject: "s", Email: "ext@acme.com", Connector: "local"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			ext(&cfg)
			cfg.GoogleDirect, cfg.RequireHD = tc.google, tc.require
			if tc.google {
				cfg.AllowedConnectors = nil
			}
			if d := New(cfg, &FakeGroupVerifier{}).Evaluate(context.Background(), tc.id); d.Allowed != tc.allowed {
				t.Fatalf("allowed=%v (%s), want %v", d.Allowed, d.Reason, tc.allowed)
			}
		})
	}
}

// RequesterDomains: any account whose signed hd is listed logs in as requester,
// alongside (not instead of) the exact user and group allowlists. An external
// domain admitted only through AllowedDomains still needs an exact user entry.
func TestRequesterDomains(t *testing.T) {
	g := func(email, hd string) *oidc.Identity {
		return &oidc.Identity{Subject: "1077", Email: email, HostedDomain: hd}
	}
	tests := []struct {
		name      string
		id        *oidc.Identity
		allowed   bool
		requester bool
	}{
		{name: "hd in requester domains", id: g("anyone@example.com", "example.com"), allowed: true, requester: true},
		{name: "exact external user still admitted", id: g("ext@acme.com", "acme.com"), allowed: true, requester: true},
		{name: "external domain not domain-wide", id: g("other@acme.com", "acme.com")},
		{name: "no hd never matches a requester domain", id: g("anyone@example.com", "")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			cfg.AllowedConnectors, cfg.GoogleDirect, cfg.RequireHD = nil, true, true
			cfg.AllowedDomains = []string{"example.com", "acme.com"}
			cfg.AllowedUsers = []string{"ext@acme.com"}
			cfg.RequesterDomains = []string{"Example.com"}
			d := New(cfg, &FakeGroupVerifier{}).Evaluate(context.Background(), tc.id)
			if d.Allowed != tc.allowed || d.Requester != tc.requester {
				t.Fatalf("got %+v, want allowed=%v requester=%v", d, tc.allowed, tc.requester)
			}
		})
	}
}
