package eks

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/smithy-go"
	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
)

// API is the narrow slice of *eks.Client the adapter uses (the real client
// satisfies it as is; tests use ekfake). There is no Update* call, no
// cluster, node group, Fargate or add-on write and no Kubernetes API at all:
// the adapter never edits RBAC, aws-auth, an existing entry's groups or
// username, or the cluster's authentication mode (EKS-002).
type API interface {
	DescribeCluster(context.Context, *eks.DescribeClusterInput, ...func(*eks.Options)) (*eks.DescribeClusterOutput, error)
	ListAccessEntries(context.Context, *eks.ListAccessEntriesInput, ...func(*eks.Options)) (*eks.ListAccessEntriesOutput, error)
	DescribeAccessEntry(context.Context, *eks.DescribeAccessEntryInput, ...func(*eks.Options)) (*eks.DescribeAccessEntryOutput, error)
	ListAssociatedAccessPolicies(context.Context, *eks.ListAssociatedAccessPoliciesInput, ...func(*eks.Options)) (*eks.ListAssociatedAccessPoliciesOutput, error)

	// Writes: STANDARD entries the broker creates, and associations.
	CreateAccessEntry(context.Context, *eks.CreateAccessEntryInput, ...func(*eks.Options)) (*eks.CreateAccessEntryOutput, error)
	DeleteAccessEntry(context.Context, *eks.DeleteAccessEntryInput, ...func(*eks.Options)) (*eks.DeleteAccessEntryOutput, error)
	AssociateAccessPolicy(context.Context, *eks.AssociateAccessPolicyInput, ...func(*eks.Options)) (*eks.AssociateAccessPolicyOutput, error)
	DisassociateAccessPolicy(context.Context, *eks.DisassociateAccessPolicyInput, ...func(*eks.Options)) (*eks.DisassociateAccessPolicyOutput, error)
}

var _ API = (*eks.Client)(nil)

// Reconcile difference kinds (providers.Difference.Kind). The worker adds
// the association kinds from its own assignment readback.
const (
	DriftEntryRetained         = "EKS_ENTRY_RETAINED"          // broker entry without associations (cleanup did not run or failed)
	DriftAccessModeUnsupported = "EKS_ACCESS_MODE_UNSUPPORTED" // cluster switched to CONFIG_MAP
	DriftAssociationChanged    = "EKS_ASSOCIATION_CHANGED"     // owned association's scope changed out of band
	DriftAssociationLost       = "EKS_ASSOCIATION_LOST"        // owned association removed out of band
)

// Observed attribute names (providers.ObservedState.Attributes).
const (
	AttrEntryPresent       = "entry_present"
	AttrEntryType          = "entry_type"
	AttrEntryBrokerCreated = "entry_broker_created"
	AttrEntryOperation     = "entry_operation" // the TagOperation of a broker-created entry
	AttrScopeType          = "scope_type"
	AttrNamespaces         = "namespaces"
	AttrClusterTags        = "cluster_tags" // live cluster tags (JSON), for the fresh protect-tag check
	AttrEntryTags          = "entry_tags"   // live entry tags (JSON)
)

// transientCodes are retried; every other API error is permanent (spec 8.3).
// ResourceInUse is a create race or an in-progress change: re-read and retry.
var transientCodes = []string{"ServerException", "ServiceUnavailableException", "ThrottlingException",
	"ResourcePropagationDelayException", "ResourceInUseException"}

func code(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

func notFound(err error) bool { return code(err) == "ResourceNotFoundException" }

func classify(op string, err error) error {
	if err == nil {
		return nil
	}
	var ae smithy.APIError
	if errors.As(err, &ae) && !slices.Contains(transientCodes, ae.ErrorCode()) && ae.ErrorFault() != smithy.FaultServer {
		return fmt.Errorf("eks: %s: %w: %w", op, providers.ErrPermanent, err)
	}
	return fmt.Errorf("eks: %s: %w", op, err)
}

func perm(format string, a ...any) error {
	return fmt.Errorf("eks: %w: %s", providers.ErrPermanent, fmt.Sprintf(format, a...))
}

// Provider is the EKS access entry adapter for one account (spec 9.3), one
// API client per region. It returns observations only. It creates only
// STANDARD entries without Kubernetes groups or username, never modifies or
// deletes an entry it did not create, never writes over a present
// association (the API upserts, matrix K6b), and removes only an association
// whose live scope is the one recorded. It does no internal retries:
// readback after eventual consistency is the worker's loop.
type Provider struct {
	account string
	apis    map[string]API
}

var _ providers.Provider = (*Provider)(nil)

// New returns the adapter for account with one region's client.
func New(account, region string, api API) *Provider {
	return &Provider{account: account, apis: map[string]API{region: api}}
}

// AddRegion serves another region of the same account.
func (p *Provider) AddRegion(region string, api API) *Provider {
	p.apis[region] = api
	return p
}

// edge parses an association target of this account and a served region.
func (p *Provider) edge(t providers.Target, needPrincipal bool) (Edge, API, error) {
	e, err := ParseEdgeKey(t.EdgeKey)
	switch {
	case err != nil:
		return e, nil, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	case e.Account != p.account:
		return e, nil, perm("edge %s is outside account %s", t.EdgeKey, p.account)
	case p.apis[e.Region] == nil:
		return e, nil, perm("region %s is not configured", e.Region)
	case needPrincipal && t.PrincipalID == "":
		return e, nil, perm("no mapped IAM principal for %s", t.EdgeKey)
	}
	return e, p.apis[e.Region], nil
}

// state is one live readback of an association target.
type state struct {
	edge        Edge
	clusterTags map[string]string
	entry       *types.AccessEntry // nil: no entry for the principal
	assoc       *types.AssociatedAccessPolicy
	assocs      int // associations on the entry
	scope       Scope
	scopeParsed bool
}

func (st state) brokerEntry() bool { return st.entry != nil && brokerTags(st.entry.Tags) }

func brokerTags(tags map[string]string) bool {
	return tags[TagOwner] == TagOwnerValue && tags[TagOperation] != ""
}

// cluster reads the cluster and requires a mode with access entries (K1).
func cluster(ctx context.Context, api API, name string) (*types.Cluster, error) {
	out, err := api.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: aws.String(name)})
	switch {
	case notFound(err):
		return nil, perm("cluster %s does not exist", name)
	case err != nil:
		return nil, classify("DescribeCluster", err)
	case out.Cluster == nil:
		return nil, errors.New("eks: DescribeCluster returned no cluster")
	}
	return out.Cluster, nil
}

func authMode(c *types.Cluster) string {
	if c.AccessConfig == nil {
		return ""
	}
	return string(c.AccessConfig.AuthenticationMode)
}

func supported(c *types.Cluster) error {
	if m := authMode(c); !AccessEntriesSupported(m) {
		return perm("cluster %s authentication mode %q has no access entries (API or API_AND_CONFIG_MAP required)", aws.ToString(c.Name), m)
	}
	return nil
}

// entry reads the principal's entry (nil when absent).
func entry(ctx context.Context, api API, clusterName, principal string) (*types.AccessEntry, error) {
	out, err := api.DescribeAccessEntry(ctx, &eks.DescribeAccessEntryInput{ClusterName: aws.String(clusterName), PrincipalArn: aws.String(principal)})
	switch {
	case notFound(err):
		return nil, nil
	case err != nil:
		return nil, classify("DescribeAccessEntry", err)
	}
	return out.AccessEntry, nil
}

func associations(ctx context.Context, api API, clusterName, principal string) ([]types.AssociatedAccessPolicy, error) {
	var out []types.AssociatedAccessPolicy
	pg := eks.NewListAssociatedAccessPoliciesPaginator(api, &eks.ListAssociatedAccessPoliciesInput{ClusterName: aws.String(clusterName),
		PrincipalArn: aws.String(principal)})
	for pg.HasMorePages() {
		o, err := pg.NextPage(ctx)
		if notFound(err) {
			return nil, nil // the entry went away between reads
		}
		if err != nil {
			return nil, classify("ListAssociatedAccessPolicies", err)
		}
		out = append(out, o.AssociatedAccessPolicies...)
	}
	return out, nil
}

func scopeFrom(a *types.AccessScope) (Scope, bool) {
	if a == nil {
		return Scope{}, false
	}
	s, err := NewScope(ScopeType(a.Type), a.Namespaces)
	return s, err == nil
}

func (p *Provider) read(ctx context.Context, t providers.Target) (state, API, error) {
	e, api, err := p.edge(t, false)
	if err != nil {
		return state{}, nil, err
	}
	st := state{edge: e}
	c, err := cluster(ctx, api, e.Cluster)
	if err != nil {
		return st, api, err
	}
	st.clusterTags = c.Tags
	if err := supported(c); err != nil {
		return st, api, err
	}
	if st.entry, err = entry(ctx, api, e.Cluster, e.PrincipalARN); err != nil || st.entry == nil {
		return st, api, err
	}
	if typ := aws.ToString(st.entry.Type); typ != EntryTypeStandard {
		return st, api, perm("access entry for %s is %s, not STANDARD: never associated or changed (EKS-002)", e.PrincipalARN, typ)
	}
	as, err := associations(ctx, api, e.Cluster, e.PrincipalARN)
	if err != nil {
		return st, api, err
	}
	st.assocs = len(as)
	for i := range as {
		if aws.ToString(as[i].PolicyArn) == e.PolicyARN {
			st.assoc = &as[i]
			st.scope, st.scopeParsed = scopeFrom(as[i].AccessScope)
		}
	}
	return st, api, nil
}

func hashJSON(v any) string {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		panic(fmt.Sprintf("eks: hash: %v", err)) // plain data: cannot fail
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

func namespacesJSON(ns []string) string {
	if ns == nil {
		ns = []string{}
	}
	b, _ := json.Marshal(ns) // strings: cannot fail
	return string(b)
}

func tagsJSON(m map[string]string) string {
	b, _ := json.Marshal(nonNil(m), json.Deterministic(true)) // strings: cannot fail
	return string(b)
}

func stamp(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// observed: Present is the policy ARN associated (any scope). The hash binds
// principal, policy, scope, the association's associatedAt and the entry's
// identity (ARN, createdAt), so it equals any later readback of the same
// association and differs for one removed and recreated, even with the same
// scope (Codex P3 H5). Entry facts and live tags are attributes for the
// worker's checks, outside the hash.
func (st state) observed(t providers.Target) providers.ObservedState {
	o := providers.ObservedState{Target: t, ObservedAt: time.Now().UTC(), Attributes: map[string]string{
		AttrEntryPresent: strconv.FormatBool(st.entry != nil), AttrClusterTags: tagsJSON(st.clusterTags)}}
	if st.entry != nil {
		o.Attributes[AttrEntryTags] = tagsJSON(st.entry.Tags)
		o.Attributes[AttrEntryType] = aws.ToString(st.entry.Type)
		o.Attributes[AttrEntryBrokerCreated] = strconv.FormatBool(st.brokerEntry())
		if st.brokerEntry() {
			o.Attributes[AttrEntryOperation] = st.entry.Tags[TagOperation]
		}
	}
	if st.assoc == nil {
		return o
	}
	o.Present = true
	id := map[string]string{"edge": st.edge.Key(), "principal_arn": st.edge.PrincipalARN, "policy_arn": st.edge.PolicyARN,
		"associated_at": stamp(st.assoc.AssociatedAt), "entry_arn": aws.ToString(st.entry.AccessEntryArn),
		"entry_created_at": stamp(st.entry.CreatedAt)}
	if st.assoc.AccessScope != nil {
		id[AttrScopeType] = string(st.assoc.AccessScope.Type)
		id[AttrNamespaces] = namespacesJSON(st.scope.Namespaces)
		if !st.scopeParsed {
			id[AttrNamespaces] = namespacesJSON(st.assoc.AccessScope.Namespaces)
		}
	}
	for k, v := range id {
		o.Attributes[k] = v
	}
	o.Hash = hashJSON(id)
	return o
}

// matches: the exact association with exactly the expected scope.
func (st state) matches(want Scope) bool {
	return st.assoc != nil && st.scopeParsed && st.scope.Equal(want)
}

// Inspect implements providers.Provider.
func (p *Provider) Inspect(ctx context.Context, t providers.Target) (providers.ObservedState, error) {
	st, _, err := p.read(ctx, t)
	if err != nil {
		return providers.ObservedState{}, err
	}
	return st.observed(t), nil
}

func scopeOf(ent domain.Entitlement) (Scope, error) {
	s, err := ScopeOf(ent)
	if err != nil {
		return s, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	}
	return s, nil
}

// Plan implements providers.Provider: one APPLY plus its REVOKE rollback.
func (p *Provider) Plan(_ context.Context, req providers.ApprovedRequest, observed providers.ObservedState) (providers.Plan, error) {
	if _, _, err := p.edge(req.Target, true); err != nil {
		return providers.Plan{}, err
	}
	if _, err := scopeOf(req.Entitlement); err != nil {
		return providers.Plan{}, err
	}
	op := providers.Operation{Kind: providers.OpApply, Target: req.Target, Entitlement: req.Entitlement,
		ApprovedDiffHash: req.ApprovedDiffHash, PrincipalID: req.Target.PrincipalID, Precondition: observed,
		RetryClass: providers.RetryTransient}
	rb := op
	rb.Kind = providers.OpRevoke
	return providers.Plan{GrantID: req.GrantID, ApprovedDiffHash: req.ApprovedDiffHash,
		Operations: []providers.Operation{op}, Rollback: []providers.Operation{rb}}, nil
}

// Preflight implements providers.Provider: a fresh readback of the target.
func (p *Provider) Preflight(ctx context.Context, plan providers.Plan) (providers.Evidence, error) {
	if len(plan.Operations) == 0 {
		return providers.Evidence{}, perm("empty plan")
	}
	o, err := p.Inspect(ctx, plan.Operations[0].Target)
	if err != nil {
		return providers.Evidence{}, err
	}
	return providers.Evidence{Observed: o, Digest: hashJSON(map[string]any{"edge": o.Target.EdgeKey, "present": o.Present, "hash": o.Hash})}, nil
}

func awsScope(s Scope) *types.AccessScope {
	return &types.AccessScope{Type: types.AccessScopeType(s.Type), Namespaces: slices.Clone(s.Namespaces)}
}

// Apply implements providers.Provider. With no entry for the principal it
// creates a STANDARD one carrying the broker creation tags (idempotent per
// operation via ClientRequestToken); a present entry is used as is and never
// changed. A present association (any scope) is NOOP_ALREADY_PRESENT.
// EKS has no conditional association write (the call upserts), so absence
// is established by this fresh readback under the worker's entry lock, which
// excludes every other broker writer on the entry (Codex P3 H1/H3). An
// out-of-band writer racing that window cannot be excluded by the API: the
// response's associatedAt != modifiedAt exposes the overwrite, the result is
// NOOP_ALREADY_PRESENT, so the worker never owns it (SEC-003) and holds the
// grant AMBIGUOUS_OWNERSHIP with a drift event and alert.
func (p *Provider) Apply(ctx context.Context, op providers.Operation) (providers.OperationResult, error) {
	noop := providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}
	if _, _, err := p.edge(op.Target, true); err != nil {
		return providers.OperationResult{}, err
	}
	want, err := scopeOf(op.Entitlement)
	if err != nil {
		return providers.OperationResult{}, err
	}
	st, api, err := p.read(ctx, op.Target)
	if err != nil {
		return providers.OperationResult{}, err
	}
	if st.assoc != nil {
		return noop, nil
	}
	e := st.edge
	cl, pr := aws.String(e.Cluster), aws.String(e.PrincipalARN)
	if st.entry == nil {
		_, err := api.CreateAccessEntry(ctx, &eks.CreateAccessEntryInput{ClusterName: cl, PrincipalArn: pr,
			Type: aws.String(EntryTypeStandard), ClientRequestToken: aws.String(op.ID.String()),
			Tags: map[string]string{TagOwner: TagOwnerValue, TagOperation: op.ID.String()}})
		if err != nil {
			return providers.OperationResult{}, classify("CreateAccessEntry", err)
		}
	}
	out, err := api.AssociateAccessPolicy(ctx, &eks.AssociateAccessPolicyInput{ClusterName: cl, PrincipalArn: pr,
		PolicyArn: aws.String(e.PolicyARN), AccessScope: awsScope(want)})
	if err != nil {
		// Never delete the entry here (Codex P3 H2): another grant may depend
		// on it. An entry this call created stays until the worker's guarded,
		// serialized cleanup removes it; Reconcile reports it meanwhile.
		return providers.OperationResult{}, classify("AssociateAccessPolicy", err)
	}
	if a := out.AssociatedAccessPolicy; a != nil && a.AssociatedAt != nil && a.ModifiedAt != nil && !a.AssociatedAt.Equal(*a.ModifiedAt) {
		return noop, nil
	}
	return providers.OperationResult{Outcome: providers.OutcomeApplied}, nil
}

// VerifyApply implements providers.Provider: the exact policy ARN with
// exactly the approved scope, on a STANDARD entry.
func (p *Provider) VerifyApply(ctx context.Context, op providers.Operation) (providers.Verification, error) {
	want, err := scopeOf(op.Entitlement)
	if err != nil {
		return providers.Verification{}, err
	}
	st, _, err := p.read(ctx, op.Target)
	if err != nil {
		return providers.Verification{}, err
	}
	o := st.observed(op.Target)
	return providers.Verification{Present: o.Present, MatchesExpected: st.matches(want), Observed: o}, nil
}

// Revoke implements providers.Provider: disassociates the policy only when
// its live scope is exactly the recorded one; already absent is a no-op. The
// entry is never touched here (CleanupEntry).
func (p *Provider) Revoke(ctx context.Context, op providers.Operation) (providers.OperationResult, error) {
	noop := providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}
	want, err := scopeOf(op.Entitlement)
	if err != nil {
		return providers.OperationResult{}, err
	}
	st, api, err := p.read(ctx, op.Target)
	switch {
	case err != nil:
		return providers.OperationResult{}, err
	case st.assoc == nil:
		return noop, nil
	case !st.matches(want):
		return providers.OperationResult{}, perm("association %s scope changed out of band: never removed", st.edge.Key())
	}
	_, err = api.DisassociateAccessPolicy(ctx, &eks.DisassociateAccessPolicyInput{ClusterName: aws.String(st.edge.Cluster),
		PrincipalArn: aws.String(st.edge.PrincipalARN), PolicyArn: aws.String(st.edge.PolicyARN)})
	if notFound(err) {
		return noop, nil
	}
	if err != nil {
		return providers.OperationResult{}, classify("DisassociateAccessPolicy", err)
	}
	return providers.OperationResult{Outcome: providers.OutcomeApplied}, nil
}

// VerifyRevoke implements providers.Provider.
func (p *Provider) VerifyRevoke(ctx context.Context, op providers.Operation) (providers.Verification, error) {
	st, _, err := p.read(ctx, op.Target)
	if err != nil {
		return providers.Verification{}, err
	}
	o := st.observed(op.Target)
	return providers.Verification{Present: o.Present, MatchesExpected: !o.Present, Observed: o}, nil
}

// CleanupEntry deletes the target's access entry only when it is a STANDARD
// entry carrying the broker owner tag and creatorOp as its operation tag (the
// caller proved creatorOp is one of its own EKS APPLY operations) and it has
// no associations at all. deleted is true once readback shows no entry.
// The worker calls it under the entry lock it also holds from the APPLY
// recheck through Apply, so no broker association can land between the
// association list and the delete (Codex P3 H3).
func (p *Provider) CleanupEntry(ctx context.Context, t providers.Target, creatorOp uuid.UUID) (bool, error) {
	st, api, err := p.read(ctx, t)
	switch {
	case err != nil:
		return false, err
	case st.entry == nil:
		return true, nil
	case !st.brokerEntry() || st.entry.Tags[TagOperation] != creatorOp.String() || st.assocs > 0:
		return false, nil
	}
	e := st.edge
	_, err = api.DeleteAccessEntry(ctx, &eks.DeleteAccessEntryInput{ClusterName: aws.String(e.Cluster), PrincipalArn: aws.String(e.PrincipalARN)})
	if err != nil && !notFound(err) {
		return false, classify("DeleteAccessEntry", err)
	}
	en, err := entry(ctx, api, e.Cluster, e.PrincipalARN)
	return err == nil && en == nil, err
}

// CancelInvitation implements providers.Provider: EKS has no invitations.
func (*Provider) CancelInvitation(context.Context, providers.Operation, string) (providers.OperationResult, error) {
	return providers.OperationResult{}, perm("EKS has no invitations")
}

// scopeCluster parses an eks scope key of this provider.
func (p *Provider) scopeCluster(scope providers.Scope) (string, API, error) {
	acct, region, name, err := ParseClusterKey(scope.ScopeKey)
	switch {
	case err != nil:
		return "", nil, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	case acct != p.account || p.apis[region] == nil:
		return "", nil, perm("scope %s is outside account %s or its configured regions", scope.ScopeKey, p.account)
	}
	return name, p.apis[region], nil
}

func entryKeys(ctx context.Context, api API, clusterName string) ([]string, error) {
	var out []string
	pg := eks.NewListAccessEntriesPaginator(api, &eks.ListAccessEntriesInput{ClusterName: aws.String(clusterName)})
	for pg.HasMorePages() {
		o, err := pg.NextPage(ctx)
		if err != nil {
			return nil, classify("ListAccessEntries", err)
		}
		out = append(out, o.AccessEntries...)
	}
	return out, nil
}

// DiscoverPageSize is the ListAccessEntries page (MaxResults) of one discovery chunk: a chunk reads one page of
// access entries plus each entry's describe and associations.
const DiscoverPageSize = 10

// Discover implements providers.Provider for one registered cluster: the cluster (tags, authentication mode,
// status) in the first chunk, then every access entry (any type, tags, broker creation evidence) and, for IAM
// user entries, every association edge with its scope, one ListAccessEntries page per chunk (the cursor is its
// NextToken). Read-only. A cluster without access entry support yields the cluster alone.
func (p *Provider) Discover(ctx context.Context, scope providers.Scope, cursor string) ([]providers.Resource, string, error) {
	name, api, err := p.scopeCluster(scope)
	if err != nil {
		return nil, "", err
	}
	var out []providers.Resource
	in := &eks.ListAccessEntriesInput{ClusterName: aws.String(name), MaxResults: aws.Int32(DiscoverPageSize)}
	if cursor != "" {
		in.NextToken = aws.String(cursor)
	} else {
		c, err := cluster(ctx, api, name)
		if err != nil {
			return nil, "", err
		}
		out = append(out, providers.Resource{Key: scope.ScopeKey, Kind: "resource", ProviderIDs: map[string]string{IDARN: aws.ToString(c.Arn), IDName: name},
			Tags: nonNil(c.Tags), Metadata: map[string]string{MetaAuthMode: authMode(c), MetaClusterStatus: string(c.Status)}})
		if supported(c) != nil {
			return out, "", nil
		}
	}
	l, err := api.ListAccessEntries(ctx, in)
	if err != nil {
		return nil, "", classify("ListAccessEntries", err)
	}
	for _, pr := range l.AccessEntries {
		rs, err := discoverEntry(ctx, api, scope.ScopeKey, name, pr)
		if err != nil {
			return nil, "", err
		}
		out = append(out, rs...)
	}
	return out, aws.ToString(l.NextToken), nil
}

// discoverEntry reads one access entry and, for an IAM user entry, its association edges (none when the
// entry was deleted since listing).
func discoverEntry(ctx context.Context, api API, scopeKey, name, pr string) ([]providers.Resource, error) {
	en, err := entry(ctx, api, name, pr)
	if err != nil || en == nil {
		return nil, err
	}
	groups, _ := json.Marshal(nonNilS(en.KubernetesGroups)) // strings: cannot fail
	out := []providers.Resource{{Key: scopeKey + "/entry/" + pr, Kind: "resource",
		ProviderIDs: map[string]string{IDARN: aws.ToString(en.AccessEntryArn)}, Tags: nonNil(en.Tags),
		Metadata: map[string]string{MetaEntryType: aws.ToString(en.Type), MetaPrincipalARN: pr, MetaKubernetesGroups: string(groups),
			MetaBrokerCreated: strconv.FormatBool(brokerTags(en.Tags))}}}
	// ponytail: associations of role/node entries are not discovered (they are never requestable).
	if _, err := ParseEntryKey(scopeKey + "/entry/" + pr); err != nil {
		return out, nil
	}
	as, err := associations(ctx, api, name, pr)
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		e, err := ParseEdgeKey(scopeKey + "/entry/" + pr + "/assoc/" + aws.ToString(a.PolicyArn))
		if err != nil {
			continue
		}
		md := map[string]string{}
		if a.AccessScope != nil {
			md[MetaScopeType] = string(a.AccessScope.Type)
			ns := slices.Sorted(slices.Values(a.AccessScope.Namespaces))
			md[MetaNamespaces] = namespacesJSON(slices.Compact(ns))
		}
		if a.AssociatedAt != nil {
			md[MetaAssociatedAt] = a.AssociatedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, providers.Resource{Key: e.Key(), Kind: "edge", ParentKeys: e.ParentKeys(), ProviderIDs: map[string]string{},
			Tags: map[string]string{}, Metadata: md})
	}
	return out, nil
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilS(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Reconcile implements providers.Provider: read-only. It reports a cluster
// that lost access entry support and every broker-created entry left with no
// associations (retained after cleanup failed or was skipped). Owned
// associations that changed or went missing are found by the worker's
// assignment readback, which never restores them.
func (p *Provider) Reconcile(ctx context.Context, scope providers.Scope) ([]providers.Difference, error) {
	name, api, err := p.scopeCluster(scope)
	if err != nil {
		return nil, err
	}
	c, err := cluster(ctx, api, name)
	if err != nil {
		return nil, err
	}
	diff := func(key, kind string, attrs map[string]string) providers.Difference {
		return providers.Difference{EdgeKey: key, Kind: kind,
			Observed: providers.ObservedState{Present: true, Attributes: attrs, Hash: hashJSON(attrs), ObservedAt: time.Now().UTC()}}
	}
	if supported(c) != nil {
		return []providers.Difference{diff(scope.ScopeKey, DriftAccessModeUnsupported, map[string]string{MetaAuthMode: authMode(c)})}, nil
	}
	principals, err := entryKeys(ctx, api, name)
	if err != nil {
		return nil, err
	}
	var out []providers.Difference
	for _, pr := range principals {
		en, err := entry(ctx, api, name, pr)
		if err != nil {
			return out, err
		}
		if en == nil || !brokerTags(en.Tags) {
			continue // not ours: never reported as ours, never touched
		}
		as, err := associations(ctx, api, name, pr)
		if err != nil {
			return out, err
		}
		if len(as) == 0 {
			out = append(out, diff(scope.ScopeKey+"/entry/"+pr, DriftEntryRetained, map[string]string{MetaPrincipalARN: pr,
				TagOperation: en.Tags[TagOperation]}))
		}
	}
	return out, nil
}

// ObservedScope is the live access scope in a readback's attributes (ok false
// when no association or an unparseable scope was read).
func ObservedScope(attrs map[string]string) (Scope, bool) {
	var ns []string
	if err := json.Unmarshal([]byte(attrs[AttrNamespaces]), &ns); err != nil {
		return Scope{}, false
	}
	s, err := NewScope(ScopeType(attrs[AttrScopeType]), ns)
	return s, err == nil
}
