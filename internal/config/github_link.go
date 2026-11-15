package config

import "errors"

// validateGithubLink checks LEASEGATE_GITHUB_LINK_* (Phase 4 workstream B).
// Stub: configuring the link client fails closed until the flow lands.
func (c Config) validateGithubLink() []error {
	if c.GithubLink.ClientID != "" {
		return []error{errors.New("LEASEGATE_GITHUB_LINK_CLIENT_ID: not implemented yet")}
	}
	return nil
}
