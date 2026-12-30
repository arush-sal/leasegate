package auth

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
)

func TestStaticVerifier(t *testing.T) {
	f := filepath.Join(t.TempDir(), "dir.json")
	if err := os.WriteFile(f, []byte(`{"eng@example.com":["Alice@Example.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.Env, cfg.Directory.Mode, cfg.Directory.StaticFile = "dev", "static", f
	v, err := NewGroupVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		g, e string
		want bool
	}{{"eng@example.com", "alice@example.com", true}, {"group:eng@example.com", "ALICE@example.com", true},
		{"eng@example.com", "bob@example.com", false}, {"ops@example.com", "alice@example.com", false}} {
		if got, err := v.IsMember(context.Background(), c.g, c.e); err != nil || got != c.want {
			t.Errorf("%v = %v, %v", c, got, err)
		}
	}
}

func TestStaticVerifierRefusedInProduction(t *testing.T) {
	var cfg config.Config
	cfg.Env, cfg.Directory.Mode, cfg.Directory.StaticFile = "production", "static", "x"
	if _, err := NewGroupVerifier(cfg); err == nil {
		t.Error("static directory allowed in production")
	}
}

func TestStaticVerifierBadFile(t *testing.T) {
	var cfg config.Config
	cfg.Env, cfg.Directory.Mode, cfg.Directory.StaticFile = "dev", "static", filepath.Join(t.TempDir(), "nope")
	if _, err := NewGroupVerifier(cfg); err == nil {
		t.Error("missing file accepted")
	}
}

func TestUnknownModeRejected(t *testing.T) {
	var cfg config.Config
	cfg.Directory.Mode = "ldap"
	if _, err := NewGroupVerifier(cfg); err == nil {
		t.Error("unknown mode accepted")
	}
}

func TestGoogleModeNeedsCredentials(t *testing.T) {
	var cfg config.Config
	cfg.Directory.Mode = "google"
	if _, err := NewGroupVerifier(cfg); err == nil {
		t.Error("google mode without credentials accepted")
	}
}

// Mode none needs no credentials (also in production) and never confirms a membership.
func TestNoneModeNeverConfirms(t *testing.T) {
	var cfg config.Config
	cfg.Directory.Mode, cfg.Env = "none", "production"
	gv, err := NewGroupVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := gv.IsMember(context.Background(), "admins@example.com", "alice@example.com"); ok || err == nil {
		t.Fatalf("none verifier answered %v, %v; want false with an error", ok, err)
	}
}
