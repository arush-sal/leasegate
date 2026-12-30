package policy

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/github"
)

// Overlay is the operator's policy data (LEASEGATE_POLICY_DATA_FILE, chart
// policy.data), merged at load into data.data.limits. Approver lists hold
// "group:<email>", "user:<email>" (matched against the verified login email)
// or "user:<google_sub>" entries; emails must be lowercase. required_approvers is the
// most specific non-empty list (REPLACE): catalog item > scope > provider >
// global ApproverGroups.
type Overlay struct {
	ApproverGroups           []string            `json:"approver_groups,omitempty"`
	ApproverGroupsByProvider map[string][]string `json:"approver_groups_by_provider,omitempty"`
	ApproverGroupsByScope    map[string][]string `json:"approver_groups_by_scope,omitempty"`
	ApproverGroupsByCatalog  map[string][]string `json:"approver_groups_by_catalog,omitempty"`
}

var overlayProviders = []string{"aws", "eks", "github", "mock"}

// IsZero reports an empty overlay (no file or an empty document).
func (o Overlay) IsZero() bool {
	return len(o.ApproverGroups) == 0 && len(o.ApproverGroupsByProvider) == 0 &&
		len(o.ApproverGroupsByScope) == 0 && len(o.ApproverGroupsByCatalog) == 0
}

// ParseOverlay strictly decodes a YAML or JSON overlay: unknown fields,
// duplicate keys and invalid entries are errors.
func ParseOverlay(raw []byte) (Overlay, error) {
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return Overlay{}, fmt.Errorf("policy data: %w", err)
	}
	if generic == nil {
		generic = map[string]any{}
	}
	js, err := json.Marshal(generic)
	if err != nil {
		return Overlay{}, fmt.Errorf("policy data: %w", err)
	}
	var o Overlay
	if err := json.Unmarshal(js, &o, json.RejectUnknownMembers(true)); err != nil {
		return Overlay{}, fmt.Errorf("policy data: %w", err)
	}
	return o, o.validate()
}

// LoadOverlayFile reads path; an empty path is the empty overlay.
func LoadOverlayFile(path string) (Overlay, error) {
	if path == "" {
		return Overlay{}, nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path (LEASEGATE_POLICY_DATA_FILE)
	if err != nil {
		return Overlay{}, fmt.Errorf("policy data: %w", err)
	}
	return ParseOverlay(raw)
}

func (o Overlay) validate() error {
	if err := validApprovers("approver_groups", o.ApproverGroups); err != nil {
		return err
	}
	for name, rules := range map[string]map[string][]string{"approver_groups_by_provider": o.ApproverGroupsByProvider,
		"approver_groups_by_scope": o.ApproverGroupsByScope, "approver_groups_by_catalog": o.ApproverGroupsByCatalog} {
		for k, list := range rules {
			switch {
			case strings.TrimSpace(k) == "":
				return fmt.Errorf("policy data: %s: blank key", name)
			case name == "approver_groups_by_provider" && !slices.Contains(overlayProviders, k):
				return fmt.Errorf("policy data: %s: unknown provider %q", name, k)
			case len(list) == 0:
				// An empty specific rule would replace the broader lists with nothing: nobody could approve.
				return fmt.Errorf("policy data: %s[%s]: empty approver list (remove the rule instead)", name, k)
			}
			if err := validApprovers(name+"["+k+"]", list); err != nil {
				return err
			}
		}
	}
	return nil
}

func validApprovers(where string, list []string) error {
	seen := map[string]bool{}
	for _, a := range list {
		kind, id, ok := strings.Cut(a, ":")
		if !ok || (kind != "group" && kind != "user") || id == "" || strings.ContainsAny(id, " \t\r\n") {
			return fmt.Errorf("policy data: %s: %q must be group:<email>, user:<email> or user:<google_sub>", where, a)
		}
		if (kind == "group" || strings.Contains(id, "@")) && id != strings.ToLower(id) {
			return fmt.Errorf("policy data: %s: %q must be lowercase (emails and groups are matched lowercased)", where, a)
		}
		if seen[a] {
			return fmt.Errorf("policy data: %s: duplicate %q", where, a)
		}
		seen[a] = true
	}
	return nil
}

// Canonical is the overlay's deterministic JSON (sorted keys, empty fields
// omitted): the bytes hashed into the effective digest.
func (o Overlay) Canonical() ([]byte, error) {
	return json.Marshal(o, json.Deterministic(true))
}

// effectiveDigest is the bundle digest when there is no overlay, else
// "sha256:" + hex sha256("<bundle digest>\n<canonical overlay JSON>").
func effectiveDigest(bundle string, o Overlay) (string, error) {
	if o.IsZero() {
		return bundle, nil
	}
	c, err := o.Canonical()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(bundle+"\n"+string(c)))), nil
}

// merge writes the overlay into the loaded data document data.data.limits.
func (o Overlay) merge(docs map[string]any) error {
	d, _ := docs["data"].(map[string]any)
	limits, _ := d["limits"].(map[string]any)
	if limits == nil {
		if o.IsZero() {
			return nil
		}
		return errors.New("policy: bundle has no data/limits.json to merge the policy data into")
	}
	if o.ApproverGroups != nil {
		limits["approver_groups"] = anyList(o.ApproverGroups)
	}
	for key, rules := range map[string]map[string][]string{"approver_groups_by_provider": o.ApproverGroupsByProvider,
		"approver_groups_by_scope": o.ApproverGroupsByScope, "approver_groups_by_catalog": o.ApproverGroupsByCatalog} {
		if rules == nil {
			continue
		}
		m := map[string]any{}
		for k, v := range rules {
			m[k] = anyList(v)
		}
		limits[key] = m
	}
	return nil
}

func anyList(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// Groups lists every group the overlay names (without "group:", lowercased,
// sorted, deduplicated).
func (o Overlay) Groups() []string {
	return o.principals(func(a string) (string, bool) { return strings.CutPrefix(a, "group:") })
}

// EmailUsers lists every "user:<email>" principal (without "user:", sorted,
// deduplicated); "user:<google_sub>" entries are not emails and are skipped.
func (o Overlay) EmailUsers() []string {
	return o.principals(func(a string) (string, bool) {
		u, ok := strings.CutPrefix(a, "user:")
		return u, ok && strings.Contains(u, "@")
	})
}

// HasGroups reports whether any approver rule names a group.
func (o Overlay) HasGroups() bool { return len(o.Groups()) > 0 }

func (o Overlay) principals(pick func(string) (string, bool)) []string {
	lists := [][]string{o.ApproverGroups}
	for _, rules := range []map[string][]string{o.ApproverGroupsByProvider, o.ApproverGroupsByScope, o.ApproverGroupsByCatalog} {
		for _, l := range rules {
			lists = append(lists, l)
		}
	}
	var out []string
	for _, l := range lists {
		for _, a := range l {
			if v, ok := pick(a); ok {
				out = append(out, strings.ToLower(v))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// UnconfiguredGroups lists the overlay groups missing from configured (the
// LEASEGATE_AUTH_APPROVER_GROUPS and _ADMIN_GROUPS values): the session only
// carries configured groups, so members of any other group can never approve.
func UnconfiguredGroups(o Overlay, configured []string) []string {
	known := map[string]bool{}
	for _, g := range configured {
		known[strings.ToLower(strings.TrimPrefix(g, "group:"))] = true
	}
	var out []string
	for _, g := range o.Groups() {
		if !known[g] {
			out = append(out, g)
		}
	}
	return out
}

// UnconfiguredUsers lists the overlay's "user:<email>" approvers missing from
// configured (LEASEGATE_AUTH_APPROVER_USERS and _ADMIN_USERS): without the
// approver role they can never approve.
func UnconfiguredUsers(o Overlay, configured []string) []string {
	known := map[string]bool{}
	for _, u := range configured {
		known[strings.ToLower(strings.TrimSpace(u))] = true
	}
	var out []string
	for _, u := range o.EmailUsers() {
		if !known[u] {
			out = append(out, u)
		}
	}
	return out
}

// ScopeKeyOf is the approved-scope key an edge belongs to (aws: the account
// id; eks: the cluster key; github: the org key); "" when there is none.
func ScopeKeyOf(provider, edgeKey string) string {
	switch provider {
	case "aws":
		if e, err := awsiam.ParseEdgeKey(edgeKey); err == nil {
			return e.Account
		}
	case "eks":
		if e, err := eks.ParseEdgeKey(edgeKey); err == nil {
			return e.ClusterKey()
		}
	case "github":
		if e, err := github.ParseEdgeKey(edgeKey); err == nil {
			return github.OrgKey(e.Org)
		}
	}
	return ""
}
