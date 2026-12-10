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

// applyOIDCMode drops the default Dex connector pin in google mode unless the
// operator set LEASEGATE_AUTH_ALLOWED_CONNECTORS (which validateOIDC rejects).
func (c *Config) applyOIDCMode(getenv func(string) string) {
	if c.OIDC.Mode == OIDCModeGoogle && getenv("LEASEGATE_AUTH_ALLOWED_CONNECTORS") == "" &&
		getenv("LEASEGATE_AUTH_ALLOWED_CONNECTORS_FILE") == "" {
		c.Auth.AllowedConnectors = nil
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
