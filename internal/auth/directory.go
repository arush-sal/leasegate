// Package auth wires the group verifier chosen by configuration.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/arush-sal/leasegate/internal/auth/googledir"
	authpolicy "github.com/arush-sal/leasegate/internal/auth/policy"
	"github.com/arush-sal/leasegate/internal/config"
)

// NewGroupVerifier returns the Google Directory verifier, or the file-backed
// static one (dev only; also refused here so a misconfigured production fails).
func NewGroupVerifier(cfg config.Config) (authpolicy.GroupVerifier, error) {
	switch cfg.Directory.Mode {
	case "google":
		return googledir.New(cfg, nil)
	case "static":
		if cfg.Env == "production" {
			return nil, fmt.Errorf("auth: static directory is dev-only")
		}
		return newStatic(cfg.Directory.StaticFile)
	case "none":
		return noDirectory{}, nil
	default:
		return nil, fmt.Errorf("auth: unknown directory mode %q", cfg.Directory.Mode)
	}
}

// noDirectory backs LEASEGATE_DIRECTORY_MODE=none, which config validation
// allows only when no group rule is configured: it never confirms a group.
type noDirectory struct{}

func (noDirectory) IsMember(context.Context, string, string) (bool, error) {
	return false, errors.New("auth: no directory configured (LEASEGATE_DIRECTORY_MODE=none)")
}

// static is a JSON file {"group@x": ["member@x", ...]}, lowercased on load.
type static map[string]map[string]bool

func newStatic(path string) (static, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("auth: static directory: %w", err)
	}
	var in map[string][]string
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("auth: static directory %s: %w", path, err)
	}
	s := static{}
	for g, ms := range in {
		set := map[string]bool{}
		for _, m := range ms {
			set[strings.ToLower(m)] = true
		}
		s[strings.ToLower(g)] = set
	}
	return s, nil
}

func (s static) IsMember(_ context.Context, group, email string) (bool, error) {
	return s[strings.ToLower(strings.TrimPrefix(group, "group:"))][strings.ToLower(email)], nil
}
