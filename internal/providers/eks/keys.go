// Package eks is the Amazon EKS access entry provider (Phase 3, spec 9.3).
// keys.go is SDK-free and is the frozen cross-workstream contract: the
// canonical key grammar (docs/terraform-ownership.md section 3), the
// entitlement kind and access scope, the per-cluster allowlist, discovery
// metadata names and broker ownership markers. Workstream A owns the package;
// B (API, policy) imports these.
//
// Only an IAM user principal (the beneficiary's Phase 2 mapping, ID-003) can
// appear in a key: roles, node, Fargate, service-linked and other system
// principals are outside the grammar and so never requestable (EKS-002).
// Commercial partition only.
package eks

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
)

// ErrInvalidKey is returned for any key outside the grammar.
var ErrInvalidKey = errors.New("eks: invalid key")

// ErrInvalidScope is returned for an entitlement or allowlist outside the rules.
var ErrInvalidScope = errors.New("eks: invalid access scope")

// KindAccessPolicy is the only requestable entitlement kind (domain.Entitlement.Kind).
// Its Permission is the access scope type (PermCluster or PermNamespace) and
// domain.Entitlement.EKS.Namespaces lists the namespaces of a namespace scope.
const (
	KindAccessPolicy = "eks_access_policy_association"
	PermCluster      = string(ScopeCluster)
	PermNamespace    = string(ScopeNamespace)
)

// ScopeType is an EKS accessScope type.
type ScopeType string

// Access scope types.
const (
	ScopeCluster   ScopeType = "cluster"
	ScopeNamespace ScopeType = "namespace"
)

// Limits on caller input.
const (
	MaxNamespaces         = 25 // per request
	MaxAllowedNamespaces  = 200
	MaxAllowedPolicyARNs  = 50
	EntryTypeStandard     = "STANDARD" // the only entry type ever created or associated (matrix K9)
	AuthModeAPI           = "API"
	AuthModeAPIAndConfig  = "API_AND_CONFIG_MAP"
	AuthModeConfigMapOnly = "CONFIG_MAP" // no access entries: blocked (matrix K1)
)

// AccessEntriesSupported reports whether a cluster authentication mode
// supports access entries (matrix K1).
func AccessEntriesSupported(mode string) bool {
	return mode == AuthModeAPI || mode == AuthModeAPIAndConfig
}

// resources.provider_ids keys written by Discover.
const (
	IDARN  = "arn"  // cluster ARN, access entry ARN
	IDName = "name" // cluster name
)

// resources.metadata keys written by Discover (providers.Resource.Metadata).
const (
	MetaAuthMode         = "authentication_mode"     // cluster: accessConfig.authenticationMode
	MetaClusterStatus    = "cluster_status"          // cluster: ACTIVE, CREATING, ...
	MetaEntryType        = "entry_type"              // entry: STANDARD, EC2_LINUX, FARGATE_LINUX, ...
	MetaPrincipalARN     = "principal_arn"           // entry
	MetaKubernetesGroups = "kubernetes_groups"       // entry: JSON array (never written by the broker)
	MetaBrokerCreated    = "broker_created"          // entry: "true" only with TagOwner + TagOperation (creation evidence)
	MetaScopeType        = "access_scope_type"       // association: cluster | namespace
	MetaNamespaces       = "access_scope_namespaces" // association: canonical JSON array (sorted, unique)
	MetaAssociatedAt     = "associated_at"           // association: RFC 3339
)

// Broker creation evidence on access entries the broker creates (ADR-0014):
// CreateAccessEntry tags. The operation tag binds the entry to one APPLY.
// Associations carry no tags; their ownership is the APPLY's recorded outcome.
const (
	TagOwner      = awsiam.TagOwner
	TagOwnerValue = awsiam.TagOwnerValue
	TagOperation  = awsiam.TagOperation
)

var (
	accountRe   = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe    = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	clusterRe   = regexp.MustCompile(`^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$`)
	userARNRe   = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):user/(?:[!-.0-~]+/)*([A-Za-z0-9+=,.@_-]{1,64})$`)
	policyARNRe = regexp.MustCompile(`^arn:aws:eks::aws:cluster-access-policy/[A-Za-z0-9]{1,128}$`)
	namespaceRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

// ValidPolicyARN reports whether arn is an EKS access policy ARN.
func ValidPolicyARN(arn string) bool { return policyARNRe.MatchString(arn) }

// ValidNamespace reports whether ns is a literal Kubernetes namespace name.
// Wildcards are rejected: overlap semantics are unverified (matrix K11).
func ValidNamespace(ns string) bool { return namespaceRe.MatchString(ns) }

// ClusterKey is aws/<acct>/eks/<region>/<cluster>; it is also the
// approved_provider_scopes.scope_key of a registered cluster.
func ClusterKey(account, region, cluster string) string {
	return "aws/" + account + "/eks/" + region + "/" + cluster
}

// ParseClusterKey parses a cluster key.
func ParseClusterKey(key string) (account, region, cluster string, err error) {
	parts := strings.Split(key, "/")
	if len(parts) != 5 || parts[0] != "aws" || !accountRe.MatchString(parts[1]) || parts[2] != "eks" ||
		!regionRe.MatchString(parts[3]) || !clusterRe.MatchString(parts[4]) {
		return "", "", "", fmt.Errorf("%w: %q", ErrInvalidKey, key)
	}
	return parts[1], parts[3], parts[4], nil
}

// Edge is a parsed access policy association (or, with PolicyARN empty, an
// access entry). PrincipalARN is the mapped IAM user's ARN exactly as IAM
// reports it.
type Edge struct {
	Account, Region, Cluster string
	PrincipalARN             string
	PolicyARN                string
}

// ClusterKey is the edge's cluster key.
func (e Edge) ClusterKey() string { return ClusterKey(e.Account, e.Region, e.Cluster) }

// EntryKey is aws/<acct>/eks/<region>/<cluster>/entry/<principal_arn>.
func (e Edge) EntryKey() string { return e.ClusterKey() + "/entry/" + e.PrincipalARN }

// Key is the association edge key: <entry key>/assoc/<policy_arn>.
func (e Edge) Key() string { return e.EntryKey() + "/assoc/" + e.PolicyARN }

// PrincipalKey is the IAM user resource key of the principal
// (aws/<acct>/iam/user/<name>); it must equal the beneficiary's active
// identity mapping (identity_mappings.provider_principal_name, ID-003).
func (e Edge) PrincipalKey() string {
	if n := e.UserName(); n != "" {
		return awsiam.UserKey(e.Account, n)
	}
	return ""
}

// UserName is the IAM user name of the principal ARN ("" when not a user).
func (e Edge) UserName() string {
	if m := userARNRe.FindStringSubmatch(e.PrincipalARN); m != nil {
		return m[2]
	}
	return ""
}

// ParentKeys are the canonical parents of an association: cluster, then IAM
// principal. The access entry is deliberately not a parent (it may not exist
// yet, and the broker creates it): the worker checks a present entry
// separately (type STANDARD, protect tag, admin selection) before any write.
func (e Edge) ParentKeys() []string { return []string{e.ClusterKey(), e.PrincipalKey()} }

func parse(key string, wantAssoc bool) (Edge, error) {
	bad := fmt.Errorf("%w: %q", ErrInvalidKey, key)
	parts := strings.SplitN(key, "/", 6) // aws, acct, eks, region, cluster, rest
	if len(parts) != 6 {
		return Edge{}, bad
	}
	acct, region, cluster, err := ParseClusterKey(strings.Join(parts[:5], "/"))
	if err != nil {
		return Edge{}, bad
	}
	rest, ok := strings.CutPrefix(parts[5], "entry/")
	if !ok {
		return Edge{}, bad
	}
	e := Edge{Account: acct, Region: region, Cluster: cluster, PrincipalARN: rest}
	if wantAssoc {
		i := strings.LastIndex(rest, "/assoc/")
		if i < 0 {
			return Edge{}, bad
		}
		e.PrincipalARN, e.PolicyARN = rest[:i], rest[i+len("/assoc/"):]
		if !ValidPolicyARN(e.PolicyARN) {
			return Edge{}, bad
		}
	}
	// A principal path holding "/assoc/" would make entry and association keys ambiguous.
	if m := userARNRe.FindStringSubmatch(e.PrincipalARN); m == nil || m[1] != acct || strings.Contains(e.PrincipalARN, "/assoc/") {
		return Edge{}, bad
	}
	return e, nil
}

// ParseEntryKey parses an access entry key.
func ParseEntryKey(key string) (Edge, error) { return parse(key, false) }

// ParseEdgeKey parses an association edge key.
func ParseEdgeKey(key string) (Edge, error) { return parse(key, true) }

// DeriveParents gives an EKS association that has no stored row yet its
// canonical parents (guard.DerivedParents.Derive); other keys are not ok.
func DeriveParents(edgeKey string) ([]string, bool) {
	e, err := ParseEdgeKey(edgeKey)
	if err != nil {
		return nil, false
	}
	return e.ParentKeys(), true
}

// Scope is a canonical EKS accessScope: namespaces sorted and unique, empty
// for cluster scope. Two requests for the same policy ARN on the same entry
// are compatible only when their scopes are Equal (spec 4.5, T-10).
type Scope struct {
	Type       ScopeType `json:"type"`
	Namespaces []string  `json:"namespaces,omitzero"`
}

// Equal reports exact scope equality (both canonical).
func (s Scope) Equal(o Scope) bool {
	return s.Type == o.Type && slices.Equal(s.Namespaces, o.Namespaces)
}

// NewScope validates and canonicalizes a scope.
func NewScope(t ScopeType, namespaces []string) (Scope, error) {
	ns := slices.Clone(namespaces)
	slices.Sort(ns)
	ns = slices.Compact(ns)
	switch t {
	case ScopeCluster:
		if len(ns) != 0 {
			return Scope{}, fmt.Errorf("%w: cluster scope takes no namespaces", ErrInvalidScope)
		}
		return Scope{Type: t}, nil
	case ScopeNamespace:
		if len(ns) == 0 || len(ns) > MaxNamespaces || len(ns) != len(namespaces) {
			return Scope{}, fmt.Errorf("%w: namespace scope needs 1-%d unique namespaces", ErrInvalidScope, MaxNamespaces)
		}
		for _, n := range ns {
			if !ValidNamespace(n) {
				return Scope{}, fmt.Errorf("%w: namespace %q", ErrInvalidScope, n)
			}
		}
		return Scope{Type: t, Namespaces: ns}, nil
	}
	return Scope{}, fmt.Errorf("%w: type %q", ErrInvalidScope, t)
}

// ScopeOf is the canonical scope of an EKS entitlement.
func ScopeOf(ent domain.Entitlement) (Scope, error) {
	if ent.Kind != KindAccessPolicy || ent.IAM != nil {
		return Scope{}, fmt.Errorf("%w: entitlement kind must be %s", ErrInvalidScope, KindAccessPolicy)
	}
	var ns []string
	if ent.EKS != nil {
		ns = ent.EKS.Namespaces
	}
	return NewScope(ScopeType(ent.Permission), ns)
}

// ClusterConfig is a registered cluster's admin allowlist
// (approved_provider_scopes.eks_config). A request is eligible only for an
// allowlisted policy ARN, and for namespace scope only with allowlisted
// namespaces. Cluster scope takes one of two forms, never both:
// AllowClusterScope (every allowlisted policy) or ClusterScopePolicyARNs (only
// those, a subset of AllowedPolicyARNs).
type ClusterConfig struct {
	AllowedPolicyARNs []string `json:"allowed_policy_arns"`
	AllowedNamespaces []string `json:"allowed_namespaces"`
	AllowClusterScope bool     `json:"allow_cluster_scope"`

	ClusterScopePolicyARNs []string `json:"cluster_scope_policy_arns,omitempty"`
}

// Validate checks an allowlist before it is stored.
func (c ClusterConfig) Validate() error {
	switch {
	case len(c.AllowedPolicyARNs) == 0 || len(c.AllowedPolicyARNs) > MaxAllowedPolicyARNs:
		return fmt.Errorf("%w: 1-%d allowed_policy_arns required", ErrInvalidScope, MaxAllowedPolicyARNs)
	case len(c.AllowedNamespaces) > MaxAllowedNamespaces:
		return fmt.Errorf("%w: at most %d allowed_namespaces", ErrInvalidScope, MaxAllowedNamespaces)
	case c.AllowClusterScope && len(c.ClusterScopePolicyARNs) > 0:
		return fmt.Errorf("%w: set allow_cluster_scope or cluster_scope_policy_arns, not both", ErrInvalidScope)
	case !c.AllowClusterScope && len(c.ClusterScopePolicyARNs) == 0 && len(c.AllowedNamespaces) == 0:
		return fmt.Errorf("%w: allow cluster scope or at least one namespace", ErrInvalidScope)
	}
	for _, a := range c.AllowedPolicyARNs {
		if !ValidPolicyARN(a) {
			return fmt.Errorf("%w: policy ARN %q", ErrInvalidScope, a)
		}
	}
	for i, a := range c.ClusterScopePolicyARNs {
		if !slices.Contains(c.AllowedPolicyARNs, a) || slices.Contains(c.ClusterScopePolicyARNs[:i], a) {
			return fmt.Errorf("%w: cluster_scope_policy_arns must be unique allowed_policy_arns: %q", ErrInvalidScope, a)
		}
	}
	for _, n := range c.AllowedNamespaces {
		if !ValidNamespace(n) {
			return fmt.Errorf("%w: namespace %q", ErrInvalidScope, n)
		}
	}
	return nil
}

// Allows reports whether the allowlist permits policyARN with scope s
// (canonical, from ScopeOf).
func (c ClusterConfig) Allows(policyARN string, s Scope) bool {
	if !slices.Contains(c.AllowedPolicyARNs, policyARN) {
		return false
	}
	switch s.Type {
	case ScopeCluster:
		if len(c.ClusterScopePolicyARNs) > 0 { // the list wins: never wider than it
			return slices.Contains(c.ClusterScopePolicyARNs, policyARN)
		}
		return c.AllowClusterScope
	case ScopeNamespace:
		return len(s.Namespaces) > 0 && !slices.ContainsFunc(s.Namespaces, func(n string) bool {
			return !slices.Contains(c.AllowedNamespaces, n)
		})
	}
	return false
}
