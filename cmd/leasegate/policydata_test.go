package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/policy"
)

func TestPolicyDataFindings(t *testing.T) {
	approvers := policy.Overlay{ApproverGroups: []string{"group:approvers@example.com"},
		ApproverGroupsByProvider: map[string][]string{"aws": {"group:admins@example.com"}}}
	for _, c := range []struct {
		name, env       string
		o               policy.Overlay
		approverGroups  []string
		adminGroups     []string
		wantFail, wantW int
	}{
		{"none configured production", config.EnvProduction, policy.Overlay{}, nil, nil, 1, 0},
		{"none configured staging", config.EnvStaging, policy.Overlay{}, nil, nil, 1, 0},
		{"none configured dev", config.EnvDev, policy.Overlay{}, nil, nil, 0, 1},
		{"only specific rules", config.EnvProduction, policy.Overlay{ApproverGroupsByProvider: map[string][]string{"aws": {"group:a@example.com"}}},
			[]string{"a@example.com"}, nil, 1, 0},
		{"consistent", config.EnvProduction, approvers, []string{"approvers@example.com"}, []string{"group:Admins@example.com"}, 0, 0},
		{"group not configured production", config.EnvProduction, approvers, []string{"approvers@example.com"}, nil, 1, 0},
		{"group not configured staging", config.EnvStaging, approvers, nil, nil, 1, 0},
		{"group not configured dev", config.EnvDev, approvers, nil, nil, 0, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var cfg config.Config
			cfg.Env, cfg.Auth.ApproverGroups, cfg.Auth.AdminGroups = c.env, c.approverGroups, c.adminGroups
			fails, warns := policyDataFindings(cfg, c.o)
			if len(fails) != c.wantFail || len(warns) != c.wantW {
				t.Fatalf("fails %q warns %q", fails, warns)
			}
		})
	}
	var cfg config.Config
	cfg.Env = config.EnvProduction
	fails, _ := policyDataFindings(cfg, approvers)
	if !slices.ContainsFunc(fails, func(s string) bool {
		return strings.Contains(s, "admins@example.com") && strings.Contains(s, "LEASEGATE_AUTH_APPROVER_GROUPS")
	}) {
		t.Fatalf("finding does not name the group and the variable: %q", fails)
	}
}

func TestLoadPolicyWithDataFile(t *testing.T) {
	var cfg config.Config
	cfg.Policy.EvalTimeout = 1e9
	e, err := loadPolicy(context.Background(), cfg)
	if err != nil || e.Digest() != e.BundleDigest() {
		t.Fatalf("no data file: %v", err)
	}
	cfg.Policy.DataFile = filepath.Join(t.TempDir(), "policy-data.yaml")
	if err := os.WriteFile(cfg.Policy.DataFile, []byte("approver_groups: [\"group:a@example.com\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err = loadPolicy(context.Background(), cfg)
	if err != nil || e.Digest() == e.BundleDigest() || !slices.Equal(e.Overlay().ApproverGroups, []string{"group:a@example.com"}) {
		t.Fatalf("data file: %v", err)
	}
	if err := os.WriteFile(cfg.Policy.DataFile, []byte("approver_group: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPolicy(context.Background(), cfg); err == nil {
		t.Fatal("invalid data file loaded")
	}
	// Release pinning compares the bundle digest, not the effective one.
	old := policyDigest
	defer func() { policyDigest = old }()
	_ = os.WriteFile(cfg.Policy.DataFile, []byte("approver_groups: [\"group:a@example.com\"]\n"), 0o600)
	policyDigest = e.BundleDigest()
	if _, err := loadPolicy(context.Background(), cfg); err != nil {
		t.Fatalf("pinned bundle digest: %v", err)
	}
	policyDigest = "sha256:stale"
	if _, err := loadPolicy(context.Background(), cfg); err == nil {
		t.Fatal("stale build digest accepted")
	}
}

func TestPolicyDataFindingsUsersAndDirectoryNone(t *testing.T) {
	var cfg config.Config
	cfg.Env, cfg.Auth.ApproverUsers = config.EnvProduction, []string{"lead@example.com"}
	o := policy.Overlay{ApproverGroups: []string{"user:lead@example.com", "user:other@example.com"}}
	fails, _ := policyDataFindings(cfg, o)
	if len(fails) != 1 || !strings.Contains(fails[0], "other@example.com") || !strings.Contains(fails[0], "LEASEGATE_AUTH_APPROVER_USERS") {
		t.Fatalf("user consistency: %q", fails)
	}
	cfg.Auth.AdminUsers = []string{"other@example.com"}
	if fails, _ = policyDataFindings(cfg, o); len(fails) != 0 {
		t.Fatalf("admin user counts as configured: %q", fails)
	}
	cfg.Directory.Mode, cfg.Auth.ApproverGroups = "none", []string{"a@example.com"}
	o.ApproverGroups = append(o.ApproverGroups, "group:a@example.com")
	if fails, _ = policyDataFindings(cfg, o); len(fails) != 1 || !strings.Contains(fails[0], "LEASEGATE_DIRECTORY_MODE=none") {
		t.Fatalf("directory none with group principals: %q", fails)
	}
}
