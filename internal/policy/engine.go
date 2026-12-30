// Package policy evaluates the embedded LeaseGate Rego bundle (ADR-0002) and
// composes the decision with the independent Go hard guards.
//
// Every failure mode (load, compile, undefined, conflicting or mistyped
// result, unknown field or enum, timeout, panic) is a DENY_POLICY_ERROR.
package policy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/loader"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/open-policy-agent/opa/v1/storage/inmem"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/iampolicy"
)

// Entrypoint is a Rego decision document (spec 7.2).
type Entrypoint string

// Entrypoints prepared at load. Every one must be defined by the bundle.
const (
	EntrypointRequest   Entrypoint = "data.leasegate.request.decision"
	EntrypointEmergency Entrypoint = "data.leasegate.emergency.decision"
	EntrypointAdmin     Entrypoint = "data.leasegate.admin.decision"
	EntrypointApproval  Entrypoint = "data.leasegate.approval.decision"
	EntrypointProvision Entrypoint = "data.leasegate.provision.decision"
	// EntrypointConfiguration decides admin configuration changes (scopes,
	// resource selection, identity mappings); never a provider write.
	EntrypointConfiguration Entrypoint = "data.leasegate.configuration.decision"
)

var entrypoints = []Entrypoint{EntrypointRequest, EntrypointEmergency, EntrypointAdmin, EntrypointApproval, EntrypointProvision,
	EntrypointConfiguration}

// SchemaVersion is the Input contract version (schemas/policy-input.json).
// Load rejects a bundle whose data.leasegate.lib.input_schema_version differs.
const SchemaVersion = "5"

const schemaVersionRef = "data.leasegate.lib.input_schema_version"

// Code is the decision outcome recorded in audit.
type Code string

// Decision codes.
const (
	CodeAllow       Code = "ALLOW"
	CodeDeny        Code = "DENY"
	CodePolicyError Code = "DENY_POLICY_ERROR"
)

// ErrPolicyError wraps every policy evaluation failure.
var ErrPolicyError = errors.New("policy: DENY_POLICY_ERROR")

// Input is policy input (schemas/policy-input.json). The server builds it;
// trusted fields (actor, ownership, context) never come from the caller.
type Input struct {
	SchemaVersion   string      `json:"schema_version"`
	Action          Action      `json:"action"`
	Actor           Actor       `json:"actor"`
	Beneficiary     Principal   `json:"beneficiary"`
	Request         RequestInfo `json:"request"`
	Resource        Resource    `json:"resource"`
	Entitlement     Entitlement `json:"entitlement"`
	DurationSeconds int64       `json:"duration_seconds"`
	Reason          string      `json:"reason"`
	Ownership       Ownership   `json:"ownership"`
	Context         EvalContext `json:"context"`
	IAM             *IAMContext `json:"iam"` // provider aws only; null otherwise (schema 3+)
	// Emergency is emergency.create only (absent otherwise): FLOW-004 daily cap.
	Emergency *EmergencyContext `json:"emergency,omitempty"`
}

// EmergencyContext is the server-counted emergency history of the beneficiary.
type EmergencyContext struct {
	RecentCount int `json:"recent_count"` // emergency requests in the last 24 h
}

// Actor is the authenticated session principal.
type Actor struct {
	GoogleSub        string    `json:"google_sub"`
	Email            string    `json:"email,omitempty"` // verified login email, lowercased ("user:<email>" approvers)
	Roles            []string  `json:"roles"`
	Groups           []string  `json:"groups"` // "group:<email>", directory-verified
	GroupsVerifiedAt time.Time `json:"groups_verified_at"`
}

// RequestInfo describes the request under decision. ID is empty before the
// request exists (request.create, emergency.create).
type RequestInfo struct {
	ID                       string   `json:"id"`
	RequesterSub             string   `json:"requester_sub"`
	BeneficiarySub           string   `json:"beneficiary_sub"`
	RequiredApprovers        []string `json:"required_approvers"`
	RequestedDurationSeconds int64    `json:"requested_duration_seconds"`
}

// Principal identifies a beneficiary.
type Principal struct {
	GoogleSub string `json:"google_sub"`
}

// Resource names the target by canonical keys (docs/terraform-ownership.md section 3).
type Resource struct {
	Provider     string   `json:"provider"`
	ResourceKeys []string `json:"resource_keys"`
	EdgeKey      string   `json:"edge_key"`
	// ScopeKey and CatalogID are server-derived and select the approver
	// list (ScopeKeyOf; the catalog item the request was made from).
	ScopeKey  string `json:"scope_key,omitempty"`
	CatalogID string `json:"catalog_id,omitempty"`
}

// Entitlement is the requested access (same shape as domain.Entitlement).
type Entitlement struct {
	Kind       string                 `json:"kind"`
	Permission string                 `json:"permission"`
	IAM        *domain.IAMEntitlement `json:"iam,omitzero"`
	EKS        *domain.EKSEntitlement `json:"eks,omitzero"` // provider eks (schema 4)
	// GitHub carries the requested repositories for an existing team (schema 5).
	GitHub *domain.GitHubEntitlement `json:"github,omitzero"`
}

// IAMContext is the server-derived IAM review handed to policy for provider
// aws as Input.IAM.
// Acknowledged means the approver acknowledged exactly Review.Digest
// (approval), or the stored approval did (provision).
type IAMContext struct {
	Review       iampolicy.Review `json:"review"`
	Acknowledged bool             `json:"acknowledged"`
}

// Ownership is the trusted guard snapshot passed to policy.
type Ownership struct {
	Terraform      guard.TerraformStatus `json:"terraform"`
	ProviderEdge   guard.EdgeState       `json:"provider_edge"`
	EvidenceDigest string                `json:"evidence_digest"`
}

// EvalContext carries server-generated evaluation metadata.
type EvalContext struct {
	DecisionID  string    `json:"decision_id"`
	EvaluatedAt time.Time `json:"evaluated_at"`
}

// Constraints are policy-imposed limits on an allowed grant.
type Constraints struct {
	AllowedGitHubPermissions []string `json:"allowed_github_permissions,omitempty"`
}

// Decision is the validated policy result plus audit metadata.
type Decision struct {
	ID                 string      `json:"decision_id"`
	Entrypoint         Entrypoint  `json:"entrypoint"`
	PolicyRevision     string      `json:"policy_revision"` // effective digest (bundle + policy data), set by Go
	Code               Code        `json:"code"`
	Allow              bool        `json:"allow"`
	RequiresApproval   bool        `json:"requires_approval"`
	RequiredApprovers  []string    `json:"required_approvers"`
	MaxDurationSeconds int64       `json:"max_duration_seconds"`
	Constraints        Constraints `json:"constraints"`
	Reasons            []string    `json:"reasons"`
	Err                error       `json:"-"`
	Input              Input       `json:"-"` // what was evaluated (audit evidence)
	guard              string      // PASS | DENY; empty when the guard did not run
}

// rawDecision is the Rego output contract (schemas/policy-decision.json).
// Pointers detect absent fields.
type rawDecision struct {
	Allow              *bool        `json:"allow"`
	RequiresApproval   *bool        `json:"requires_approval"`
	RequiredApprovers  *[]string    `json:"required_approvers"`
	MaxDurationSeconds *int64       `json:"max_duration_seconds"`
	Constraints        *Constraints `json:"constraints"`
	Reasons            *[]string    `json:"reasons"`
}

var githubPermissions = []string{"read", "triage", "write", "maintain", "admin"}

// Engine holds prepared queries for one immutable bundle. Safe for concurrent use.
type Engine struct {
	queries      map[Entrypoint]rego.PreparedEvalQuery
	digest       string // effective: bundle + overlay
	bundleDigest string
	overlay      Overlay
	timeout      time.Duration
}

// Option configures Load.
type Option func(*Overlay)

// WithData merges the operator's policy data overlay into data.data.limits.
func WithData(o Overlay) Option { return func(dst *Overlay) { *dst = o } }

// Load compiles fsys in strict mode, merges the policy data overlay, prepares
// every entrypoint and records the bundle and effective digests. Any problem
// is an error; callers must not fall back to a permissive policy (a nil
// *Engine denies everything).
func Load(ctx context.Context, fsys fs.FS, timeout time.Duration, opts ...Option) (*Engine, error) {
	if timeout <= 0 {
		return nil, errors.New("policy: evaluation timeout must be positive")
	}
	var overlay Overlay
	for _, o := range opts {
		o(&overlay)
	}
	if err := overlay.validate(); err != nil {
		return nil, err
	}
	bundleDigest, err := Digest(fsys)
	if err != nil {
		return nil, err
	}
	digest, err := effectiveDigest(bundleDigest, overlay)
	if err != nil {
		return nil, err
	}
	res, err := loader.NewFileLoader().WithFS(fsys).WithRegoVersion(ast.RegoV1).All([]string{"."})
	if err != nil {
		return nil, fmt.Errorf("policy: load bundle: %w", err)
	}
	if err := overlay.merge(res.Documents); err != nil {
		return nil, err
	}
	compiler := ast.NewCompiler().WithStrict(true)
	compiler.Compile(res.ParsedModules())
	if compiler.Failed() {
		return nil, fmt.Errorf("policy: compile bundle: %w", compiler.Errors)
	}
	store := inmem.NewFromObject(res.Documents)
	if err := checkSchema(ctx, compiler, store); err != nil {
		return nil, err
	}

	e := &Engine{queries: map[Entrypoint]rego.PreparedEvalQuery{}, digest: digest, bundleDigest: bundleDigest,
		overlay: overlay, timeout: timeout}
	for _, ep := range entrypoints {
		ref, err := ast.ParseRef(string(ep))
		if err != nil {
			return nil, fmt.Errorf("policy: entrypoint %s: %w", ep, err)
		}
		if len(compiler.GetRulesExact(ref)) == 0 {
			return nil, fmt.Errorf("policy: entrypoint %s not defined by bundle", ep)
		}
		pq, err := rego.New(
			rego.Query(string(ep)),
			rego.Compiler(compiler),
			rego.Store(store),
			rego.Strict(true),
			rego.StrictBuiltinErrors(true),
		).PrepareForEval(ctx)
		if err != nil {
			return nil, fmt.Errorf("policy: prepare %s: %w", ep, err)
		}
		e.queries[ep] = pq
	}
	return e, nil
}

// checkSchema requires the bundle to declare exactly SchemaVersion, so an API
// or worker never evaluates a bundle written for another input contract.
func checkSchema(ctx context.Context, c *ast.Compiler, store storage.Store) error {
	rs, err := rego.New(rego.Query(schemaVersionRef), rego.Compiler(c), rego.Store(store)).Eval(ctx)
	if err != nil {
		return fmt.Errorf("policy: input schema version: %w", err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 || rs[0].Expressions[0].Value != SchemaVersion {
		return fmt.Errorf("policy: bundle input schema version is not %q (%s)", SchemaVersion, schemaVersionRef)
	}
	return nil
}

// Digest is the bundle sha256: for every regular file, sorted by path in byte
// order, a line "<hex sha256(content)>  <path>\n" (sha256sum format); the
// digest is "sha256:" + hex sha256 of those lines. scripts/policy-digest.sh is
// the shell equivalent for policies.Bundle (TestDigestMatchesReleaseScript).
func Digest(fsys fs.FS) (string, error) {
	var paths []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			if strings.ContainsAny(p, "\n\\") {
				return fmt.Errorf("policy: unsupported file name %q", p)
			}
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("policy: digest: %w", err)
	}
	slices.Sort(paths)
	manifest := sha256.New()
	for _, p := range paths {
		f, err := fsys.Open(p)
		if err != nil {
			return "", fmt.Errorf("policy: digest: %w", err)
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		_ = f.Close() // read-only; io.Copy error above is what matters
		if err != nil {
			return "", fmt.Errorf("policy: digest %s: %w", p, err)
		}
		fmt.Fprintf(manifest, "%x  %s\n", h.Sum(nil), p)
	}
	return fmt.Sprintf("sha256:%x", manifest.Sum(nil)), nil
}

// Digest returns the effective policy digest recorded in every decision:
// the bundle digest without an overlay, else "sha256:" + hex sha256 of
// "<bundle digest>\n<Overlay.Canonical()>".
func (e *Engine) Digest() string {
	if e == nil {
		return ""
	}
	return e.digest
}

// BundleDigest is the embedded bundle's digest (release pinning, POLICY_DIGEST).
func (e *Engine) BundleDigest() string {
	if e == nil {
		return ""
	}
	return e.bundleDigest
}

// Overlay is the policy data merged at load.
func (e *Engine) Overlay() Overlay {
	if e == nil {
		return Overlay{}
	}
	return e.overlay
}

// Evaluate runs one entrypoint. It never returns an error and never panics:
// failures come back as a deny with Code DENY_POLICY_ERROR and Err set.
func (e *Engine) Evaluate(ctx context.Context, ep Entrypoint, in Input) (d Decision) {
	d = Decision{ID: uuid.Must(uuid.NewV7()).String(), Entrypoint: ep, PolicyRevision: e.Digest(), Input: in}
	defer func() {
		if r := recover(); r != nil {
			d = policyError(d, fmt.Errorf("panic: %v", r))
		}
	}()
	if e == nil {
		return policyError(d, errors.New("policy engine not loaded"))
	}
	pq, ok := e.queries[ep]
	if !ok {
		return policyError(d, fmt.Errorf("unknown entrypoint %s", ep))
	}
	in.Context.DecisionID = d.ID
	d.Input = in

	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	rs, err := pq.Eval(ctx, rego.EvalInput(in))
	// OPA only polls cancellation in long evaluations; check explicitly.
	if ctxErr := ctx.Err(); err == nil && ctxErr != nil {
		err = ctxErr
	}
	switch {
	case err != nil:
		return policyError(d, err)
	case len(rs) == 0:
		return policyError(d, errors.New("undefined decision"))
	case len(rs) > 1 || len(rs[0].Expressions) != 1:
		return policyError(d, fmt.Errorf("%d results, want exactly one", len(rs)))
	}

	raw, err := decodeDecision(rs[0].Expressions[0].Value)
	if err != nil {
		return policyError(d, err)
	}
	d.Allow, d.RequiresApproval = *raw.Allow, *raw.RequiresApproval
	d.RequiredApprovers, d.MaxDurationSeconds = *raw.RequiredApprovers, *raw.MaxDurationSeconds
	d.Constraints, d.Reasons = *raw.Constraints, *raw.Reasons
	d.Code = CodeDeny
	if d.Allow {
		d.Code = CodeAllow
	}
	return d
}

func decodeDecision(v any) (rawDecision, error) {
	var raw rawDecision
	b, err := json.Marshal(v)
	if err != nil {
		return raw, err
	}
	// json/v2 matches names case-sensitively and rejects duplicates; v1 would
	// accept "Allow" for "allow" even with DisallowUnknownFields.
	if err := jsonv2.Unmarshal(b, &raw, jsonv2.RejectUnknownMembers(true)); err != nil {
		return raw, fmt.Errorf("decision does not match contract: %w", err)
	}
	if raw.Allow == nil || raw.RequiresApproval == nil || raw.RequiredApprovers == nil ||
		raw.MaxDurationSeconds == nil || raw.Constraints == nil || raw.Reasons == nil {
		return raw, errors.New("decision missing required field")
	}
	if *raw.MaxDurationSeconds < 0 {
		return raw, errors.New("negative max_duration_seconds")
	}
	for _, a := range *raw.RequiredApprovers {
		if !strings.HasPrefix(a, "group:") && !strings.HasPrefix(a, "user:") {
			return raw, fmt.Errorf("invalid approver %q", a)
		}
	}
	if *raw.RequiresApproval && len(*raw.RequiredApprovers) == 0 {
		return raw, errors.New("requires_approval without required_approvers")
	}
	for _, p := range raw.Constraints.AllowedGitHubPermissions {
		if !slices.Contains(githubPermissions, p) {
			return raw, fmt.Errorf("unknown github permission %q", p)
		}
	}
	return raw, nil
}

func policyError(d Decision, err error) Decision {
	d.Code, d.Allow = CodePolicyError, false
	d.RequiresApproval, d.RequiredApprovers, d.MaxDurationSeconds = false, nil, 0
	d.Constraints = Constraints{}
	d.Err = fmt.Errorf("%w: %w", ErrPolicyError, err)
	d.Reasons = []string{d.Err.Error()}
	return d
}
