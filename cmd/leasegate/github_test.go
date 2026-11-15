package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The GitHub App private key is a worker-only credential: serve (the API
// process) refuses to start with it configured, before touching anything.
func TestServeRefusesGitHubAppKey(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"LEASEGATE_ENV": "dev", "LEASEGATE_DATABASE_URL": "postgres://127.0.0.1:1/x",
		"LEASEGATE_PUBLIC_URL": "http://127.0.0.1:8080", "LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE": f}
	defer func(old func(string) string) { getenv = old }(getenv)
	getenv = func(k string) string { return vars[k] }
	var o, e bytes.Buffer
	if code := run([]string{"serve"}, &o, &e); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if out := o.String() + e.String(); !strings.Contains(out, "LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY") || strings.Contains(out, "PRIVATE KEY-----") {
		t.Fatalf("output %q", out)
	}
}
