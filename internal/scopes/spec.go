// Package scopes holds the provider-scope registration rules shared by the
// admin API (POST /scopes) and the declarative scopes file applied by
// `leasegate migrate` (LEASEGATE_SCOPES_FILE).
//
// # File format
//
// YAML (or JSON): a top-level list of scopes, with the same field names as the
// register-scope API body. Unknown fields are rejected. Fields per entry:
//
//	provider: aws | eks | github          # required
//	scope_key: ...                        # aws: 12-digit account id;
//	                                      # eks: aws/<account>/eks/<region>/<cluster>;
//	                                      # github: github/<numeric org id>
//	protect_tag_key: leasegate-protect    # required (1-128 chars)
//	protect_tag_value: "true"             # 0-256 chars
//	allowed_catalogs: []                  # optional, at most 100
//	allow_terraform_tag_as_protect: false # optional; see below
//	eks:                                  # provider eks only, required
//	  allowed_policy_arns: [arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy]
//	  allowed_namespaces: [dev]
//	  allow_cluster_scope: false
//	installation_id: "12345"              # github only, required (org must already be discovered)
//	github:                               # github only, required
//	  allowed_permissions: [read, write]
//	  repo_permissions: {"123": [read]}
//	  allow_outside_collaborators: false
//	  allow_temp_teams: false
//
// A protect tag key equal to Managed-By (case-insensitive) is rejected unless
// allow_terraform_tag_as_protect is true: jobs/eks.go freshProtected checks the
// cluster's tags too, so a tag Terraform puts on every cluster would deny
// every EKS grant.
package scopes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/github"
)

var accountRe = regexp.MustCompile(`^[0-9]{12}$`)

// Spec is one scope: the register-scope API body minus the reason.
type Spec struct {
	Provider        string             `json:"provider"`
	ScopeKey        string             `json:"scope_key"`
	ProtectTagKey   string             `json:"protect_tag_key"`
	ProtectTagValue string             `json:"protect_tag_value"`
	AllowedCatalogs []string           `json:"allowed_catalogs"`
	EKS             *eks.ClusterConfig `json:"eks"`
	GitHub          *github.OrgConfig  `json:"github"`
	InstallationID  string             `json:"installation_id"`

	// File only; the API rejects it as an unknown member.
	AllowTerraformTagAsProtect bool `json:"allow_terraform_tag_as_protect,omitzero"`
}

// Validate applies the rules the admin API applies to a registration body.
func (b Spec) Validate() error {
	switch {
	case b.Provider != "eks" && b.Provider != "github" && b.Provider != "aws":
		return errors.New("only provider aws, eks and github scopes can be registered")
	case b.EKS != nil && b.Provider != "eks":
		return errors.New("eks is only for provider eks")
	case b.GitHub != nil && b.Provider != "github":
		return errors.New("github is only for provider github")
	case b.Provider == "aws" && !accountRe.MatchString(b.ScopeKey):
		return errors.New("scope_key must be a 12-digit AWS account ID")
	case strings.TrimSpace(b.ProtectTagKey) == "" || len(b.ProtectTagKey) > 128 || len(b.ProtectTagValue) > 256:
		return errors.New("protect_tag_key (1-128) and protect_tag_value (0-256) required")
	case len(b.AllowedCatalogs) > 100:
		return errors.New("too many allowed_catalogs")
	}
	switch b.Provider {
	case "github":
		if _, err := github.ParseOrgKey(b.ScopeKey); err != nil {
			return errors.New("invalid GitHub org key")
		}
		installation, err := strconv.ParseInt(b.InstallationID, 10, 64)
		if err != nil || installation <= 0 || strconv.FormatInt(installation, 10) != b.InstallationID {
			return errors.New("installation_id must be a positive decimal id")
		}
		if b.GitHub == nil {
			return errors.New("github config required")
		}
		if err := b.GitHub.Validate(); err != nil {
			return fmt.Errorf("github: %v", err)
		}
	case "eks":
		if _, _, _, err := eks.ParseClusterKey(b.ScopeKey); err != nil {
			return errors.New("scope_key must be an EKS cluster key aws/<account>/eks/<region>/<cluster>")
		}
		if b.EKS == nil {
			return errors.New("eks allowlist required for provider eks")
		}
		if err := b.EKS.Validate(); err != nil {
			return fmt.Errorf("eks: %v", err)
		}
	}
	return nil
}

// validateFile adds the file-only rules to Validate.
func (b Spec) validateFile() error {
	if err := b.Validate(); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(b.ProtectTagKey), "managed-by") && !b.AllowTerraformTagAsProtect {
		return errors.New("protect_tag_key Managed-By is rejected: jobs/eks.go freshProtected checks cluster tags too, " +
			"so a tag Terraform sets on every cluster would deny every EKS grant; use a dedicated tag, " +
			"or set allow_terraform_tag_as_protect: true on this scope")
	}
	return nil
}

// Parse strictly decodes and validates a scopes file and returns the file's
// sha256 (hex). An empty list is valid.
func Parse(raw []byte) ([]Spec, string, error) {
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return nil, "", fmt.Errorf("scopes file: %w", err)
	}
	if generic == nil {
		generic = []any{}
	}
	js, err := json.Marshal(generic)
	if err != nil {
		return nil, "", fmt.Errorf("scopes file: %w", err)
	}
	var specs []Spec
	if err := json.Unmarshal(js, &specs, json.RejectUnknownMembers(true)); err != nil {
		return nil, "", fmt.Errorf("scopes file: %w", err)
	}
	seen := map[[2]string]bool{}
	for i, s := range specs {
		if err := s.validateFile(); err != nil {
			return nil, "", fmt.Errorf("scopes file: entry %d (%s %s): %w", i+1, s.Provider, s.ScopeKey, err)
		}
		k := [2]string{s.Provider, s.ScopeKey}
		if seen[k] {
			return nil, "", fmt.Errorf("scopes file: duplicate scope %s %s", s.Provider, s.ScopeKey)
		}
		seen[k] = true
	}
	sum := sha256.Sum256(raw)
	return specs, hex.EncodeToString(sum[:]), nil
}
