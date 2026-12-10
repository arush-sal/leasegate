package policy

import (
	"context"
	"testing"

	"github.com/arush-sal/leasegate/internal/auth/oidc"
)

// Direct Google login (C3): no Dex connector; the Google-signed hd claim is the
// only domain proof, and accounts without hd need an exact AllowedUsers entry.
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
		{name: "no hd, allowlisted vendor email", cfg: func(c *Config) { c.AllowedUsers = append(c.AllowedUsers, "Vee@Vendor.io") }, id: g("vee@vendor.io", ""), allowed: true},
		{name: "no hd, allowlisted vendor admin", cfg: func(c *Config) { c.AllowedUsers, c.AdminUsers = []string{"vee@vendor.io"}, []string{"vee@vendor.io"} }, id: g("vee@vendor.io", ""), allowed: true, admin: true},
		{name: "no hd, vendor not allowlisted", id: g("vee@vendor.io", "")},
		{name: "no hd, vendor admin by email only", cfg: func(c *Config) { c.AdminUsers = []string{"vee@vendor.io"} }, id: g("vee@vendor.io", "")},
		{name: "no hd, vendor in requester group", id: g("vee@vendor.io", ""), members: map[string]bool{"eng@example.com|vee@vendor.io": true}},
		{name: "no hd, vendor with domain-only mode", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups, c.AllowAnyDomainUser = nil, nil, true }, id: g("vee@vendor.io", "")},
		{name: "no hd, allowed-domain email even if allowlisted", id: g("alice@example.com", "")},
		{name: "no hd, allowed-domain admin email", id: g("root@example.com", "")},
		{name: "no hd, allowed-domain email in domain-only mode", cfg: func(c *Config) { c.AllowedUsers, c.AllowedGroups, c.AllowAnyDomainUser = nil, nil, true }, id: g("bob@example.com", "")},
		{name: "no hd, allowed-domain email in requester group", id: g("bob@example.com", ""), members: map[string]bool{"eng@example.com|bob@example.com": true}},
		{name: "malformed hd", id: g("alice@example.com", "Kexample.com")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			cfg.AllowedConnectors, cfg.GoogleDirect = nil, true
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
