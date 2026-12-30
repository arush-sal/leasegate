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
//	eks:                                  # provider eks only, required
//	  allowed_policy_arns: [arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy]
//	  allowed_namespaces: [dev]
//	  allow_cluster_scope: false        # true: every allowed policy may be granted cluster-wide
//	  cluster_scope_policy_arns: []     # or only these (subset of allowed_policy_arns); not with true
//	protected_by_design: false            # optional; the parent carries the protect tag on purpose
//	root_selection: manageable            # aws, eks; optional: manageable | excluded. Applies the admin
//	                                      # ownership selection to the scope's root resource (aws: the account
//	                                      # aws/<account>; eks: the cluster), once it has been discovered.
//	                                      # Omitted leaves the current selection alone. Config may tighten, never
//	                                      # loosen: excluded overrides an admin selection; manageable never
//	                                      # overrides an admin EXCLUDED (kept, conflict audited once per file).
//	installation_id: "12345"              # github only, required (org must already be discovered)
//	github:                               # github only, required
//	  allowed_permissions: [read, write]
//	  repo_permissions: {"123": [read]}
//	  allow_outside_collaborators: false
//	  allow_temp_teams: false
//
// Pick a protect tag your IaC does not put on parent resources (such as the
// EKS cluster itself): if the tag is present on a parent, every grant in the
// scope is denied. `leasegate doctor` and the worker report such scopes.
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
	// ProtectedByDesign: the protect tag is on the parent resource on purpose; silences the
	// parent-protected warning and gauge (doctor still fails if the scope is requestable).
	ProtectedByDesign bool `json:"protected_by_design,omitzero"`
	// RootSelection (aws, eks): "manageable" or "excluded" applies the admin ownership selection to the scope's
	// root resource (the guard's parent of every IAM and EKS edge). Empty leaves the selection alone.
	RootSelection string `json:"root_selection,omitzero"`
}

// RootKey is the resource key RootSelection applies to: the AWS account (aws/<account>) for an aws scope,
// the cluster itself for an eks scope.
func (b Spec) RootKey() string {
	if b.Provider == "aws" {
		return "aws/" + b.ScopeKey
	}
	return b.ScopeKey
}

// SelectionValue is the stored admin selection for RootSelection ("" when unset).
func (b Spec) SelectionValue() string { return strings.ToUpper(b.RootSelection) }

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
	case b.RootSelection != "" && b.Provider == "github":
		return errors.New("root_selection is only for provider aws and eks")
	case b.RootSelection != "" && b.RootSelection != "manageable" && b.RootSelection != "excluded":
		return errors.New("root_selection must be manageable or excluded")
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
		if err := s.Validate(); err != nil {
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
