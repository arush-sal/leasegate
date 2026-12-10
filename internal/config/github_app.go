package config

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"strconv"
)

// validateGithubApp checks LEASEGATE_PROVIDERS_GITHUB_* (Phase 4 workstream
// A): a numeric App id and an RSA PEM private key when enabled; the endpoint
// override is for local fakes only (dev and loopback). Errors never include
// the key.
func (c Config) validateGithubApp() []error {
	g := c.Providers.Github
	var errs []error
	bad := func(name, msg string) {
		errs = append(errs, fmt.Errorf("LEASEGATE_PROVIDERS_GITHUB_%s: %s", name, msg))
	}
	if g.Endpoint != "" {
		u, err := url.Parse(g.Endpoint)
		switch {
		case c.Env != EnvDev:
			bad("ENDPOINT", "allowed only with LEASEGATE_ENV=dev")
		case err != nil || !loopback(u):
			bad("ENDPOINT", "must be a loopback URL")
		}
	}
	if !g.Enabled {
		return errs
	}
	if n, err := strconv.ParseInt(g.AppID, 10, 64); err != nil || n <= 0 {
		bad("APP_ID", "numeric GitHub App id required")
	}
	// An absent key is allowed: only the worker holds it (the API just lists the provider); the worker's
	// provider build rejects an empty key at startup.
	if g.PrivateKey != "" && !rsaPEM(g.PrivateKey) {
		bad("PRIVATE_KEY", "RSA PEM private key required (use _FILE)")
	}
	return errs
}

func rsaPEM(s string) bool {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return false
	}
	if _, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return true
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	_, ok := k.(*rsa.PrivateKey)
	return err == nil && ok
}
