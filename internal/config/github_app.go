package config

import "errors"

// validateGithubApp checks LEASEGATE_PROVIDERS_GITHUB_* (Phase 4 workstream A).
// Stub: enabling the provider fails closed until the adapter lands.
func (c Config) validateGithubApp() []error {
	if c.Providers.Github.Enabled {
		return []error{errors.New("LEASEGATE_PROVIDERS_GITHUB_ENABLED: not implemented yet")}
	}
	return nil
}
