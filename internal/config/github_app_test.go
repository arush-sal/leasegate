package config_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
)

// The GitHub App provider (worker only): numeric App id, an RSA PEM key
// (from a file in practice), and a dev-only loopback endpoint override.
func TestGithubAppProvider(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "app.pem")
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if err := os.WriteFile(keyFile, pemKey, 0o600); err != nil {
		t.Fatal(err)
	}
	ghEnv := func(kv map[string]string) map[string]string {
		e := dev()
		e["LEASEGATE_PROVIDERS_GITHUB_ENABLED"] = "true"
		e["LEASEGATE_PROVIDERS_GITHUB_APP_ID"] = "4242"
		e["LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE"] = keyFile
		maps.Copy(e, kv)
		for k, v := range kv {
			if v == "" {
				delete(e, k)
			}
		}
		return e
	}
	c, err := config.Load(env(ghEnv(nil)))
	if err != nil || !c.Providers.Github.Enabled || c.Providers.Github.AppID != "4242" || !strings.Contains(c.Providers.Github.PrivateKey, "PRIVATE KEY") {
		t.Fatalf("%v", err)
	}
	if c, err := config.Load(env(ghEnv(map[string]string{"LEASEGATE_PROVIDERS_GITHUB_ENDPOINT": "http://127.0.0.1:9999"}))); err != nil ||
		c.Providers.Github.Endpoint != "http://127.0.0.1:9999" {
		t.Fatalf("local endpoint: %v", err)
	}
	// The API process runs with the flag and app id but without the key (worker-only secret).
	if _, err := config.Load(env(ghEnv(map[string]string{"LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE": ""}))); err != nil {
		t.Fatalf("enabled without a key must load (api process): %v", err)
	}
	prod := map[string]string{"LEASEGATE_ENV": "production", "LEASEGATE_PROVIDERS_GITHUB_ENDPOINT": "http://127.0.0.1:9999"}
	for name, kv := range map[string]map[string]string{
		"no app id":             {"LEASEGATE_PROVIDERS_GITHUB_APP_ID": ""},
		"bad app id":            {"LEASEGATE_PROVIDERS_GITHUB_APP_ID": "app"},
		"bad key":               {"LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE": "", "LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY": "not-a-key"},
		"non-loopback endpoint": {"LEASEGATE_PROVIDERS_GITHUB_ENDPOINT": "https://ghe.example.com"},
		"endpoint outside dev":  prod,
	} {
		_, err := config.Load(env(ghEnv(kv)))
		if err == nil || !strings.Contains(err.Error(), "LEASEGATE_PROVIDERS_GITHUB_") {
			t.Errorf("%s: %v, want a LEASEGATE_PROVIDERS_GITHUB_* error", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "not-a-key") {
			t.Errorf("%s: error leaks the key value", name)
		}
	}
}
