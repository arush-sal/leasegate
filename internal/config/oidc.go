package config

import "fmt"

// OIDC modes (LEASEGATE_OIDC_MODE).
const (
	OIDCModeDex = "dex" // default: Dex in front of Google; connector pin via LEASEGATE_AUTH_ALLOWED_CONNECTORS
	// OIDCModeGoogle logs in directly against Google: no connectors, the
	// Google-signed hd claim is the only domain proof (see internal/auth/policy).
	OIDCModeGoogle = "google"
	GoogleIssuer   = "https://accounts.google.com"
)

// applyOIDCMode applies the google-mode defaults for settings the operator
// left unset: no Dex connector pin, and the hosted-domain (hd) rules on.
func (c *Config) applyOIDCMode(getenv func(string) string) {
	unset := func(name string) bool { return getenv(name) == "" && getenv(name+"_FILE") == "" }
	google := c.OIDC.Mode == OIDCModeGoogle
	if google && unset("LEASEGATE_AUTH_ALLOWED_CONNECTORS") {
		c.Auth.AllowedConnectors = nil
	}
	if unset("LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN") {
		c.OIDC.RequireHostedDomain = google
	}
}

func (c Config) validateOIDC() []error {
	var errs []error
	bad := func(name, msg string) { errs = append(errs, fmt.Errorf("LEASEGATE_%s: %s", name, msg)) }
	switch c.OIDC.Mode {
	case OIDCModeDex:
	case OIDCModeGoogle:
		if c.OIDC.Issuer != GoogleIssuer {
			bad("OIDC_ISSUER", "must be "+GoogleIssuer+" with LEASEGATE_OIDC_MODE=google")
		}
		if len(c.Auth.AllowedConnectors) > 0 {
			bad("AUTH_ALLOWED_CONNECTORS", "must be empty with LEASEGATE_OIDC_MODE=google (no Dex connectors)")
		}
	default:
		bad("OIDC_MODE", `must be "dex" or "google"`)
	}
	return errs
}
