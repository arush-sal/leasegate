// Package awsiam is the AWS IAM provider (Phase 2, spec 9.2). keys.go and
// review.go are SDK-free and are the frozen cross-workstream contract: the
// canonical key grammar (docs/terraform-ownership.md section 3), entitlement
// kinds, discovery metadata names and broker ownership markers. Workstream A
// owns the package; B imports these from the API.
//
// Keys keep IAM names exactly as discovered. IAM names are unique
// case-insensitively, so a differently cased key never matches a discovered
// resource and fails closed (OWNERSHIP_UNKNOWN). Commercial partition only.
package awsiam

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrInvalidKey is returned for any key outside the grammar.
var ErrInvalidKey = errors.New("awsiam: invalid key")

// Entitlement kinds and permissions (domain.Entitlement) per requestable edge.
const (
	KindUserPolicy   = "iam_user_policy"   // attach an existing managed policy to the user (matrix I2/I3)
	KindGroupMember  = "iam_group_member"  // add the user to an existing group (I4/I5)
	KindCustomPolicy = "iam_custom_policy" // broker-owned temporary policy from IAMEntitlement.PolicyDocument (I9)
	KindRoleAssume   = "iam_role_assume"   // broker-owned sts:AssumeRole policy; trust read-only (I7)

	PermAttach = "attach"
	PermMember = "member"
	PermAssume = "assume"
)

// EdgeKind is the edge segment of an IAM edge key.
type EdgeKind string

// Edge kinds. Group and role policy attachments are discovered for review
// and reconcile but never requestable (matrix I6 UNSAFE: they change every
// member's or session's access).
const (
	EdgeUserPolicy   EdgeKind = "user-policy"
	EdgeGroupMember  EdgeKind = "group-member"
	EdgeGroupPolicy  EdgeKind = "group-policy"
	EdgeRolePolicy   EdgeKind = "role-policy"
	EdgeCustomPolicy EdgeKind = "user-custom-policy"
	EdgeRoleAssume   EdgeKind = "user-assume"
)

// ResourceType is the kind segment of an IAM resource key.
type ResourceType string

// Resource types.
const (
	TypeAccount ResourceType = "account"
	TypeUser    ResourceType = "user"
	TypeGroup   ResourceType = "group"
	TypeRole    ResourceType = "role"
	TypePolicy  ResourceType = "policy"
)

// resources.provider_ids keys written by Discover.
const (
	IDARN      = "arn"
	IDUniqueID = "unique_id" // AIDA/AGPA/AROA/ANPA: a recreated same-name principal is a new resource
	IDName     = "name"
)

// resources.metadata keys written by Discover (providers.Resource.Metadata).
const (
	MetaPath                 = "path"
	MetaPolicyDocument       = "policy_document"        // policy: default version, URL-decoded JSON
	MetaPolicyDefaultVersion = "policy_default_version" // policy: e.g. v3
	MetaTrustPolicy          = "trust_policy"           // role: URL-decoded AssumeRolePolicyDocument
	MetaMaxSessionSeconds    = "max_session_seconds"    // role: MaxSessionDuration
	MetaInlinePolicies       = "inline_policies"        // user/group/role: JSON object name -> document
	MetaPermissionsBoundary  = "permissions_boundary_arn"
	MetaBrokerOwned          = "broker_owned" // "true" only with PolicyPath + TagOwner (creation evidence)
)

// Broker ownership markers on temporary policies (creation evidence, ADR-0014).
// Name: PolicyNamePrefix + first 16 hex of the document hash + "-" + first 8
// hex of the user unique ID hash; the operation tag binds it to one APPLY.
const (
	PolicyPath       = "/leasegate/"
	PolicyNamePrefix = "leasegate-"
	TagOwner         = "leasegate:owner"
	TagOwnerValue    = "leasegate"
	TagOperation     = "leasegate:operation-id" // providers.Operation.ID
)

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]+$`)
	policyRe  = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}|aws):policy/[!-~]+$`)
	hashRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func validName(s string, maxLen int) bool { return len(s) <= maxLen && nameRe.MatchString(s) }

func validPolicy(account, arn string) bool {
	m := policyRe.FindStringSubmatch(arn)
	return m != nil && (m[1] == account || m[1] == "aws")
}

// AccountKey is the account resource key: aws/<acct>.
func AccountKey(account string) string { return "aws/" + account }

func resourceKey(account string, t ResourceType, id string) string {
	return "aws/" + account + "/iam/" + string(t) + "/" + id
}

// UserKey is aws/<acct>/iam/user/<name>.
func UserKey(account, name string) string { return resourceKey(account, TypeUser, name) }

// GroupKey is aws/<acct>/iam/group/<name>.
func GroupKey(account, name string) string { return resourceKey(account, TypeGroup, name) }

// RoleKey is aws/<acct>/iam/role/<name>.
func RoleKey(account, name string) string { return resourceKey(account, TypeRole, name) }

// PolicyKey is aws/<acct>/iam/policy/<policy_arn>; AWS managed policies are
// per-account resources too (they must be discovered and selected).
func PolicyKey(account, arn string) string { return resourceKey(account, TypePolicy, arn) }

// ParseResourceKey parses an account, user, group, role or policy key.
func ParseResourceKey(key string) (account string, t ResourceType, id string, err error) {
	bad := fmt.Errorf("%w: %q", ErrInvalidKey, key)
	rest, ok := strings.CutPrefix(key, "aws/")
	if !ok {
		return "", "", "", bad
	}
	account, rest, hasRest := strings.Cut(rest, "/")
	if !accountRe.MatchString(account) {
		return "", "", "", bad
	}
	if !hasRest {
		return account, TypeAccount, account, nil
	}
	rest, ok = strings.CutPrefix(rest, "iam/")
	typ, id, _ := strings.Cut(rest, "/")
	switch t = ResourceType(typ); {
	case !ok:
	case t == TypePolicy && validPolicy(account, id):
		return account, t, id, nil
	case (t == TypeUser || t == TypeRole) && validName(id, 64), t == TypeGroup && validName(id, 128):
		return account, t, id, nil
	}
	return "", "", "", bad
}

// Edge is a parsed IAM edge key. Names are exact discovered names.
type Edge struct {
	Account      string
	Kind         EdgeKind
	User         string // user-policy, group-member, user-custom-policy, user-assume
	Group        string // group-member, group-policy
	Role         string // role-policy, user-assume
	PolicyARN    string // user-policy, group-policy, role-policy
	DocumentHash string // user-custom-policy: lower hex sha256 of the canonical document (iampolicy.Document.Hash without "sha256:")
}

// ParseEdgeKey parses aws/<acct>/iam/<edge-kind>/<a>/<b>.
func ParseEdgeKey(key string) (Edge, error) {
	bad := fmt.Errorf("%w: %q", ErrInvalidKey, key)
	rest, ok := strings.CutPrefix(key, "aws/")
	if !ok {
		return Edge{}, bad
	}
	parts := strings.SplitN(rest, "/", 5) // acct, iam, kind, a, b (b may hold a policy ARN with slashes)
	if len(parts) != 5 || !accountRe.MatchString(parts[0]) || parts[1] != "iam" {
		return Edge{}, bad
	}
	e := Edge{Account: parts[0], Kind: EdgeKind(parts[2])}
	a, b := parts[3], parts[4]
	switch e.Kind {
	case EdgeUserPolicy:
		e.User, e.PolicyARN, ok = a, b, validName(a, 64) && validPolicy(e.Account, b)
	case EdgeGroupPolicy:
		e.Group, e.PolicyARN, ok = a, b, validName(a, 128) && validPolicy(e.Account, b)
	case EdgeRolePolicy:
		e.Role, e.PolicyARN, ok = a, b, validName(a, 64) && validPolicy(e.Account, b)
	case EdgeGroupMember:
		e.Group, e.User, ok = a, b, validName(a, 128) && validName(b, 64)
	case EdgeCustomPolicy:
		e.User, e.DocumentHash, ok = a, b, validName(a, 64) && hashRe.MatchString(b)
	case EdgeRoleAssume:
		e.User, e.Role, ok = a, b, validName(a, 64) && validName(b, 64)
	default:
		ok = false
	}
	if !ok {
		return Edge{}, bad
	}
	return e, nil
}

// Key formats the canonical edge key.
func (e Edge) Key() string {
	p := "aws/" + e.Account + "/iam/" + string(e.Kind) + "/"
	switch e.Kind {
	case EdgeUserPolicy:
		return p + e.User + "/" + e.PolicyARN
	case EdgeGroupPolicy:
		return p + e.Group + "/" + e.PolicyARN
	case EdgeRolePolicy:
		return p + e.Role + "/" + e.PolicyARN
	case EdgeGroupMember:
		return p + e.Group + "/" + e.User
	case EdgeCustomPolicy:
		return p + e.User + "/" + e.DocumentHash
	case EdgeRoleAssume:
		return p + e.User + "/" + e.Role
	}
	return ""
}

// ParentKeys are the canonical parents (resources.parent_keys) in the order of
// docs/terraform-ownership.md section 3. Discovery and the server derive an
// absent edge's parents from its key (an IAM edge need not exist to be requested).
func (e Edge) ParentKeys() []string {
	acct := AccountKey(e.Account)
	switch e.Kind {
	case EdgeUserPolicy:
		return []string{UserKey(e.Account, e.User), PolicyKey(e.Account, e.PolicyARN), acct}
	case EdgeGroupPolicy:
		return []string{GroupKey(e.Account, e.Group), PolicyKey(e.Account, e.PolicyARN), acct}
	case EdgeRolePolicy:
		return []string{RoleKey(e.Account, e.Role), PolicyKey(e.Account, e.PolicyARN), acct}
	case EdgeGroupMember:
		return []string{GroupKey(e.Account, e.Group), UserKey(e.Account, e.User), acct}
	case EdgeCustomPolicy:
		return []string{UserKey(e.Account, e.User), acct}
	case EdgeRoleAssume:
		return []string{UserKey(e.Account, e.User), RoleKey(e.Account, e.Role), acct}
	}
	return nil
}

// UserKey is the beneficiary principal's resource key ("" for group/role
// policy edges). It must equal the beneficiary's active identity mapping
// (identity_mappings.provider_principal_name, ID-003).
func (e Edge) UserKey() string {
	if e.User == "" {
		return ""
	}
	return UserKey(e.Account, e.User)
}

// Requestable reports whether a grant may create this edge.
func (e Edge) Requestable() bool { k, _ := e.Entitlement(); return k != "" }

// Entitlement is the only entitlement a request for this edge may carry
// ("" for edges that are never requestable).
func (e Edge) Entitlement() (kind, permission string) {
	switch e.Kind {
	case EdgeUserPolicy:
		return KindUserPolicy, PermAttach
	case EdgeGroupMember:
		return KindGroupMember, PermMember
	case EdgeCustomPolicy:
		return KindCustomPolicy, PermAttach
	case EdgeRoleAssume:
		return KindRoleAssume, PermAssume
	}
	return "", ""
}

// DeriveParents gives an AWS IAM edge that has no stored row yet its
// canonical parents (guard.DerivedParents.Derive); other keys are not ok.
func DeriveParents(edgeKey string) ([]string, bool) {
	e, err := ParseEdgeKey(edgeKey)
	if err != nil {
		return nil, false
	}
	return e.ParentKeys(), true
}
