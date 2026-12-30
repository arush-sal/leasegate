package main

import (
	"slices"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
)

func TestAuthConfigModes(t *testing.T) {
	var cfg config.Config
	cfg.OIDC.Mode, cfg.OIDC.Issuer = config.OIDCModeDex, "https://dex.example.com"
	cfg.Auth.AllowedDomains, cfg.Auth.AllowedConnectors = []string{"example.com"}, []string{"google"}
	oc, pc := authConfig(cfg)
	if oc.Scopes != nil || oc.HostedDomainHint != "" || pc.GoogleDirect || pc.RequireHD || !slices.Equal(pc.AllowedConnectors, []string{"google"}) {
		t.Fatalf("dex mode changed: %+v %+v", oc, pc)
	}

	cfg.OIDC.Mode, cfg.OIDC.Issuer, cfg.Auth.AllowedConnectors = config.OIDCModeGoogle, config.GoogleIssuer, nil
	cfg.OIDC.RequireHostedDomain = true
	oc, pc = authConfig(cfg)
	if !slices.Equal(oc.Scopes, []string{"email", "profile"}) || oc.HostedDomainHint != "example.com" || !pc.GoogleDirect || !pc.RequireHD {
		t.Fatalf("google mode: %+v %+v", oc, pc)
	}
	cfg.Auth.AllowedDomains = []string{"example.com", "example.org"}
	if oc, _ = authConfig(cfg); oc.HostedDomainHint != "" {
		t.Fatalf("several domains: no single hd hint, got %q", oc.HostedDomainHint)
	}
}

func TestAuthConfigRequesterDomains(t *testing.T) {
	var cfg config.Config
	cfg.Auth.RequesterDomains = []string{"example.com"}
	if _, pc := authConfig(cfg); !slices.Equal(pc.RequesterDomains, []string{"example.com"}) {
		t.Fatalf("requester domains not wired: %+v", pc.RequesterDomains)
	}
}
