package config_test

import (
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
)

func TestOIDCModeDefaultDex(t *testing.T) {
	c, err := config.Load(env(dev()))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.Mode != config.OIDCModeDex || len(c.Auth.AllowedConnectors) != 1 || c.Auth.AllowedConnectors[0] != "google" {
		t.Fatalf("mode %q connectors %v", c.OIDC.Mode, c.Auth.AllowedConnectors)
	}
}

func TestOIDCModeGoogle(t *testing.T) {
	google := func() map[string]string {
		e := dev()
		e["LEASEGATE_OIDC_MODE"] = "google"
		e["LEASEGATE_OIDC_ISSUER"] = "https://accounts.google.com"
		return e
	}
	c, err := config.Load(env(google()))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.Mode != config.OIDCModeGoogle || len(c.Auth.AllowedConnectors) != 0 {
		t.Fatalf("google mode must drop the default connector pin: mode %q connectors %v", c.OIDC.Mode, c.Auth.AllowedConnectors)
	}
	for name, tc := range map[string]struct{ k, v, want string }{
		"bad mode":                      {"LEASEGATE_OIDC_MODE", "okta", "LEASEGATE_OIDC_MODE"},
		"issuer mismatch":               {"LEASEGATE_OIDC_ISSUER", "https://dex.example.com", "LEASEGATE_OIDC_ISSUER"},
		"issuer trailing slash":         {"LEASEGATE_OIDC_ISSUER", "https://accounts.google.com/", "LEASEGATE_OIDC_ISSUER"},
		"issuer without scheme":         {"LEASEGATE_OIDC_ISSUER", "accounts.google.com", "LEASEGATE_OIDC_ISSUER"},
		"connectors set in google mode": {"LEASEGATE_AUTH_ALLOWED_CONNECTORS", "google", "LEASEGATE_AUTH_ALLOWED_CONNECTORS"},
	} {
		t.Run(name, func(t *testing.T) {
			e := google()
			e[tc.k] = tc.v
			if _, err := config.Load(env(e)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error naming %s, got %v", tc.want, err)
			}
		})
	}
	// Production rejects a non-Google issuer the same way (no override exists).
	e := google()
	e["LEASEGATE_ENV"] = "production"
	e["LEASEGATE_OIDC_ISSUER"] = "http://127.0.0.1:5556"
	if _, err := config.Load(env(e)); err == nil || !strings.Contains(err.Error(), "LEASEGATE_OIDC_ISSUER") {
		t.Fatalf("production must reject a non-Google issuer: %v", err)
	}
}

func TestOIDCRequireHostedDomain(t *testing.T) {
	for _, tc := range []struct {
		mode, issuer, set string
		want              bool
	}{
		{"", "", "", false},
		{"dex", "https://dex.example.com", "true", true},
		{"google", config.GoogleIssuer, "", true},
		{"google", config.GoogleIssuer, "false", false},
	} {
		e := dev()
		if tc.mode != "" {
			e["LEASEGATE_OIDC_MODE"], e["LEASEGATE_OIDC_ISSUER"] = tc.mode, tc.issuer
		}
		if tc.set != "" {
			e["LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN"] = tc.set
		}
		c, err := config.Load(env(e))
		if err != nil {
			t.Fatal(err)
		}
		if c.OIDC.RequireHostedDomain != tc.want {
			t.Errorf("mode %q set %q: RequireHostedDomain = %v, want %v", tc.mode, tc.set, c.OIDC.RequireHostedDomain, tc.want)
		}
	}
}
