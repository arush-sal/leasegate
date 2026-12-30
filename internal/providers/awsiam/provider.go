package awsiam

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/providers"
)

// Provider is the AWS IAM adapter for one account (spec 9.2). It returns
// observations only. It never edits trust policies, credentials or inline
// policies, never attaches to an existing group or role, and never claims or
// removes an edge it did not create (SEC-003): Apply reports a present edge
// NOOP_ALREADY_PRESENT. Every call re-checks that the user is the mapped
// principal (unique ID, ID-003). It does no internal retries: readback after
// eventual consistency is the worker's loop (VerifyTimeout).
type Provider struct {
	api     API
	account string
}

var (
	_ providers.Provider  = (*Provider)(nil)
	_ iampolicy.Simulator = (*Provider)(nil)
)

// New returns the adapter for account using api (an *iam.Client in production).
func New(account string, api API) *Provider { return &Provider{api: api, account: account} }

// Reconcile difference kinds (providers.Difference.Kind) for broker-owned policies.
const (
	DriftExternalAttachment  = "BROKER_POLICY_EXTERNAL_ATTACHMENT" // attached to anything but its own user: never delete
	DriftExtraPolicyVersions = "BROKER_POLICY_EXTRA_VERSIONS"      // someone added versions
	DriftOrphanPolicy        = "BROKER_POLICY_ORPHAN"              // unattached leftover (cleanup failed): manual removal
)

func perm(format string, a ...any) error {
	return fmt.Errorf("awsiam: %w: %s", providers.ErrPermanent, fmt.Sprintf(format, a...))
}

// edge parses a requestable edge key of this account.
func (p *Provider) edge(t providers.Target) (Edge, error) {
	e, err := ParseEdgeKey(t.EdgeKey)
	switch {
	case err != nil:
		return e, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	case e.Account != p.account:
		return e, perm("edge %s is outside account %s", t.EdgeKey, p.account)
	case !e.Requestable():
		return e, perm("edge kind %s is never written (matrix I6)", e.Kind)
	case t.PrincipalID == "":
		return e, perm("no mapped IAM principal for %s", t.EdgeKey)
	}
	return e, nil
}

// user reads the edge's user and reports whether it is still the mapped
// principal: false when it is gone or was recreated (a new unique ID).
func (p *Provider) user(ctx context.Context, name, uniqueID string) (types.User, bool, error) {
	out, err := p.api.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name)})
	switch {
	case notFound(err):
		return types.User{}, false, nil
	case err != nil:
		return types.User{}, false, classify("GetUser", err)
	case out.User == nil:
		return types.User{}, false, errors.New("awsiam: GetUser returned no user")
	}
	u := *out.User
	if !strings.HasPrefix(aws.ToString(u.Arn), "arn:aws:iam::"+p.account+":user/") {
		return u, false, perm("user %s is not in account %s (wrong credentials?)", aws.ToString(u.Arn), p.account)
	}
	return u, aws.ToString(u.UserId) == uniqueID, nil
}

// UserIs reports whether IAM user name exists now with exactly arn and
// unique ID uniqueID (ID-003): false when it is gone or was recreated under
// the same ARN. Read-only; the EKS worker hooks resolve the mapped principal
// with it before every write (Codex P3 H4).
func (p *Provider) UserIs(ctx context.Context, name, arn, uniqueID string) (bool, error) {
	u, ok, err := p.user(ctx, name, uniqueID)
	return err == nil && ok && aws.ToString(u.Arn) == arn, err
}

func (p *Provider) mustUser(ctx context.Context, e Edge, uniqueID string) (types.User, error) {
	u, ok, err := p.user(ctx, e.User, uniqueID)
	if err == nil && !ok {
		err = perm("user %s is missing or not the mapped principal (recreated?)", e.User)
	}
	return u, err
}

// pages drains an SDK paginator.
func pages[O any](ctx context.Context, pg interface {
	HasMorePages() bool
	NextPage(context.Context, ...func(*iam.Options)) (O, error)
}, op string, f func(O)) error {
	for pg.HasMorePages() {
		o, err := pg.NextPage(ctx)
		if err != nil {
			return classify(op, err)
		}
		f(o)
	}
	return nil
}

func (p *Provider) userPolicies(ctx context.Context, user string) ([]string, error) {
	var arns []string
	err := pages(ctx, iam.NewListAttachedUserPoliciesPaginator(p.api, &iam.ListAttachedUserPoliciesInput{UserName: aws.String(user)}),
		"ListAttachedUserPolicies", func(o *iam.ListAttachedUserPoliciesOutput) {
			for _, a := range o.AttachedPolicies {
				arns = append(arns, aws.ToString(a.PolicyArn))
			}
		})
	return arns, err
}

func (p *Provider) inGroup(ctx context.Context, user, group string) (bool, error) {
	in := false
	err := pages(ctx, iam.NewListGroupsForUserPaginator(p.api, &iam.ListGroupsForUserInput{UserName: aws.String(user)}),
		"ListGroupsForUser", func(o *iam.ListGroupsForUserOutput) {
			in = in || slices.ContainsFunc(o.Groups, func(g types.Group) bool { return aws.ToString(g.GroupName) == group })
		})
	return in, err
}

// defaultDocument returns a managed policy's default-version document
// (URL-decoded) and version id; ok false when the policy does not exist.
func (p *Provider) defaultDocument(ctx context.Context, arn string) (pol types.Policy, doc string, ok bool, err error) {
	out, err := p.api.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(arn)})
	switch {
	case notFound(err):
		return pol, "", false, nil
	case err != nil:
		return pol, "", false, classify("GetPolicy", err)
	}
	pol = *out.Policy
	v, err := p.api.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: aws.String(arn), VersionId: pol.DefaultVersionId})
	if err != nil {
		return pol, "", false, classify("GetPolicyVersion", err)
	}
	return pol, decode(v.PolicyVersion.Document), true, nil
}

func tagMap(ts []types.Tag) map[string]string {
	m := map[string]string{}
	for _, t := range ts {
		m[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return m
}

func brokerOwned(pol types.Policy) bool {
	return aws.ToString(pol.Path) == PolicyPath && strings.HasPrefix(aws.ToString(pol.PolicyName), PolicyNamePrefix) &&
		tagMap(pol.Tags)[TagOwner] == TagOwnerValue
}

// state is one live readback of an edge.
type state struct {
	edge      Edge
	userID    string
	mapped    bool   // the user exists and is the mapped principal
	attached  bool   // the attachment or membership exists
	brokerARN string // user-custom-policy, user-assume
	owned     bool   // broker policy carries the owner tag
	docHash   string // broker policy default-version hash
	roleARN   string // user-assume, "" if the role is gone
	trust     iampolicy.Trust
}

func (p *Provider) read(ctx context.Context, t providers.Target) (state, error) {
	e, err := p.edge(t)
	if err != nil {
		return state{}, err
	}
	st := state{edge: e}
	u, ok, err := p.user(ctx, e.User, t.PrincipalID)
	if err != nil || !ok {
		return st, err
	}
	st.mapped, st.userID = true, aws.ToString(u.UserId)
	switch e.Kind {
	case EdgeUserPolicy:
		arns, err := p.userPolicies(ctx, e.User)
		st.attached = slices.Contains(arns, e.PolicyARN)
		return st, err
	case EdgeGroupMember:
		st.attached, err = p.inGroup(ctx, e.User, e.Group)
		return st, err
	case EdgeRoleAssume:
		r, err := p.api.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(e.Role)})
		switch {
		case notFound(err):
		case err != nil:
			return st, classify("GetRole", err)
		default:
			st.roleARN = aws.ToString(r.Role.Arn)
			st.trust, _ = iampolicy.AnalyzeTrust(decode(r.Role.AssumeRolePolicyDocument), p.account, aws.ToString(u.Arn), st.userID)
		}
	}
	st.brokerARN = BrokerPolicyARN(e, st.userID)
	arns, err := p.userPolicies(ctx, e.User)
	if err != nil {
		return st, err
	}
	if st.attached = slices.Contains(arns, st.brokerARN); !st.attached {
		return st, nil
	}
	pol, doc, ok, err := p.defaultDocument(ctx, st.brokerARN)
	if err != nil || !ok {
		return st, err
	}
	st.owned = brokerOwned(pol)
	if d, err := iampolicy.Parse(doc); err == nil {
		st.docHash = d.Hash
	}
	return st, nil
}

// expectedDoc is the hash the broker policy must have ("" if unknown).
func (st state) expectedDoc() string {
	switch st.edge.Kind {
	case EdgeCustomPolicy:
		return "sha256:" + st.edge.DocumentHash
	case EdgeRoleAssume:
		if d, err := AssumeDocument(st.roleARN); st.roleARN != "" && err == nil {
			return d.Hash
		}
	}
	return ""
}

func (st state) matches() bool {
	switch st.edge.Kind {
	case EdgeUserPolicy, EdgeGroupMember:
		return st.mapped && st.attached
	}
	return st.mapped && st.attached && st.owned && st.docHash != "" && st.docHash == st.expectedDoc()
}

func hashJSON(v any) string {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		panic(fmt.Sprintf("awsiam: hash: %v", err)) // plain data: cannot fail
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

// observed is the provider-neutral view. Attributes identify exactly what
// exists (never timestamps), so the hash of a verified post-state equals any
// later readback of the same edge.
func (st state) observed(t providers.Target) providers.ObservedState {
	o := providers.ObservedState{Target: t, ObservedAt: time.Now().UTC()}
	names := st.trust.Verdict == iampolicy.TrustNamesPrincipal
	o.Present = st.mapped && (st.attached || names)
	if !o.Present {
		return o
	}
	a := map[string]string{"edge": st.edge.Key(), "principal_id": st.userID}
	switch st.edge.Kind {
	case EdgeUserPolicy:
		a["policy_arn"] = st.edge.PolicyARN
	case EdgeGroupMember:
		a["group"] = st.edge.Group
	default:
		if st.attached {
			a["policy_arn"], a["document_hash"], a["owned"] = st.brokerARN, st.docHash, strconv.FormatBool(st.owned)
		}
		if names {
			a["trust"] = string(iampolicy.TrustNamesPrincipal)
		}
		// No CreatedByOperation: the policy's operation tag proves who
		// created the policy, never who attached it, and IAM attachments
		// carry no creation evidence. Ownership needs the APPLY's recorded
		// outcome (SEC-003); a crash after attach is held AMBIGUOUS.
	}
	o.Attributes, o.Hash = a, hashJSON(a)
	return o
}

// Inspect implements providers.Provider.
func (p *Provider) Inspect(ctx context.Context, t providers.Target) (providers.ObservedState, error) {
	st, err := p.read(ctx, t)
	if err != nil {
		return providers.ObservedState{}, err
	}
	return st.observed(t), nil
}

// trustedRole reads the role and requires trust that delegates to the
// account (T-06); it returns the role ARN.
func (p *Provider) trustedRole(ctx context.Context, e Edge, u types.User) (string, error) {
	r, err := p.api.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(e.Role)})
	switch {
	case notFound(err):
		return "", perm("role %s does not exist", e.Role)
	case err != nil:
		return "", classify("GetRole", err)
	}
	t, _ := iampolicy.AnalyzeTrust(decode(r.Role.AssumeRolePolicyDocument), p.account, aws.ToString(u.Arn), aws.ToString(u.UserId))
	if t.Verdict != iampolicy.TrustDelegatesToAccount {
		return "", perm("role %s trust is %s: %s (trust is never edited)", e.Role, t.Verdict, t.Detail)
	}
	return aws.ToString(r.Role.Arn), nil
}

// document is the broker policy content for a custom or assume edge.
func (p *Provider) document(ctx context.Context, e Edge, ent domain.Entitlement, u types.User) (iampolicy.Document, error) {
	if e.Kind == EdgeCustomPolicy {
		d, err := customDocument(e, ent)
		if err != nil {
			return d, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
		}
		return d, nil
	}
	arn, err := p.trustedRole(ctx, e, u)
	if err != nil {
		return iampolicy.Document{}, err
	}
	return AssumeDocument(arn)
}

// check validates an APPLY target: requestable edge, matching entitlement,
// the mapped principal, and for broker policies their document and trust.
func (p *Provider) check(ctx context.Context, t providers.Target, ent domain.Entitlement) (Edge, types.User, iampolicy.Document, error) {
	var d iampolicy.Document
	e, err := p.edge(t)
	if err != nil {
		return e, types.User{}, d, err
	}
	if err := checkEntitlement(e, ent); err != nil {
		return e, types.User{}, d, fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	}
	u, err := p.mustUser(ctx, e, t.PrincipalID)
	if err != nil {
		return e, u, d, err
	}
	if e.Kind == EdgeCustomPolicy || e.Kind == EdgeRoleAssume {
		d, err = p.document(ctx, e, ent, u)
	}
	return e, u, d, err
}

// Plan implements providers.Provider: one APPLY plus its REVOKE rollback.
func (p *Provider) Plan(ctx context.Context, req providers.ApprovedRequest, observed providers.ObservedState) (providers.Plan, error) {
	if _, _, _, err := p.check(ctx, req.Target, req.Entitlement); err != nil {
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

// Apply implements providers.Provider. It writes only onto an absent edge:
// an existing attachment, membership or broker policy attachment is
// NOOP_ALREADY_PRESENT (SEC-003).
func (p *Provider) Apply(ctx context.Context, op providers.Operation) (providers.OperationResult, error) {
	e, u, doc, err := p.check(ctx, op.Target, op.Entitlement)
	if err != nil {
		return providers.OperationResult{}, err
	}
	noop := providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}
	applied := providers.OperationResult{Outcome: providers.OutcomeApplied}
	user := aws.String(e.User)
	switch e.Kind {
	case EdgeUserPolicy:
		if arns, err := p.userPolicies(ctx, e.User); err != nil || slices.Contains(arns, e.PolicyARN) {
			return noop, err
		}
		_, err := p.api.AttachUserPolicy(ctx, &iam.AttachUserPolicyInput{UserName: user, PolicyArn: aws.String(e.PolicyARN)})
		return applied, classify("AttachUserPolicy", err)
	case EdgeGroupMember:
		if in, err := p.inGroup(ctx, e.User, e.Group); err != nil || in {
			return noop, err
		}
		_, err := p.api.AddUserToGroup(ctx, &iam.AddUserToGroupInput{UserName: user, GroupName: aws.String(e.Group)})
		return applied, classify("AddUserToGroup", err)
	}
	arn := BrokerPolicyARN(e, aws.ToString(u.UserId))
	if arns, err := p.userPolicies(ctx, e.User); err != nil || slices.Contains(arns, arn) {
		return noop, err
	}
	created, err := p.ensurePolicy(ctx, op, arn, doc)
	if err != nil {
		return providers.OperationResult{}, err
	}
	_, err = p.api.AttachUserPolicy(ctx, &iam.AttachUserPolicyInput{UserName: user, PolicyArn: aws.String(arn)})
	if err = classify("AttachUserPolicy", err); errors.Is(err, providers.ErrPermanent) && created {
		// Never leave an orphan this call created: it is unattached and ours.
		_, derr := p.api.DeletePolicy(ctx, &iam.DeletePolicyInput{PolicyArn: aws.String(arn)})
		err = errors.Join(err, classify("DeletePolicy", derr))
	}
	return applied, err
}

// ensurePolicy creates the broker policy, or reuses it only when this same
// operation created it (a retry after a crash between create and attach).
func (p *Provider) ensurePolicy(ctx context.Context, op providers.Operation, arn string, doc iampolicy.Document) (bool, error) {
	pol, cur, ok, err := p.defaultDocument(ctx, arn)
	if err != nil {
		return false, err
	}
	if ok {
		d, perr := iampolicy.Parse(cur)
		if brokerOwned(pol) && tagMap(pol.Tags)[TagOperation] == op.ID.String() && perr == nil && d.Hash == doc.Hash {
			return false, nil
		}
		return false, perm("policy %s exists and was not created by operation %s", arn, op.ID)
	}
	_, err = p.api.CreatePolicy(ctx, &iam.CreatePolicyInput{PolicyName: aws.String(arn[strings.LastIndex(arn, "/")+1:]),
		Path: aws.String(PolicyPath), PolicyDocument: aws.String(doc.Canonical),
		Description: aws.String("LeaseGate temporary grant policy; removed when the grant ends"),
		Tags: []types.Tag{{Key: aws.String(TagOwner), Value: aws.String(TagOwnerValue)},
			{Key: aws.String(TagOperation), Value: aws.String(op.ID.String())}}})
	if code(err) == codeAlreadyExists {
		return false, fmt.Errorf("awsiam: CreatePolicy %s raced: retry reads it back: %w", arn, err) // transient
	}
	return true, classify("CreatePolicy", err)
}

// VerifyApply implements providers.Provider.
func (p *Provider) VerifyApply(ctx context.Context, op providers.Operation) (providers.Verification, error) {
	st, err := p.read(ctx, op.Target)
	if err != nil {
		return providers.Verification{}, err
	}
	o := st.observed(op.Target)
	return providers.Verification{Present: o.Present, MatchesExpected: st.matches(), Observed: o}, nil
}

// Revoke implements providers.Provider. A user that is gone or recreated no
// longer carries our edge: nothing is touched. Broker policies are removed
// only when owned; one still attached elsewhere is left (Reconcile reports it).
func (p *Provider) Revoke(ctx context.Context, op providers.Operation) (providers.OperationResult, error) {
	e, err := p.edge(op.Target)
	if err != nil {
		return providers.OperationResult{}, err
	}
	noop := providers.OperationResult{Outcome: providers.OutcomeNoopAlreadyPresent}
	done := providers.OperationResult{Outcome: providers.OutcomeApplied}
	u, ok, err := p.user(ctx, e.User, op.PrincipalID)
	if err != nil || !ok {
		return noop, err
	}
	user := aws.String(e.User)
	switch e.Kind {
	case EdgeUserPolicy:
		_, err = p.api.DetachUserPolicy(ctx, &iam.DetachUserPolicyInput{UserName: user, PolicyArn: aws.String(e.PolicyARN)})
	case EdgeGroupMember:
		_, err = p.api.RemoveUserFromGroup(ctx, &iam.RemoveUserFromGroupInput{UserName: user, GroupName: aws.String(e.Group)})
	default:
		arn := BrokerPolicyARN(e, aws.ToString(u.UserId))
		pol, err := p.api.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(arn)})
		switch {
		case notFound(err):
			return noop, nil
		case err != nil:
			return providers.OperationResult{}, classify("GetPolicy", err)
		case !brokerOwned(*pol.Policy):
			return providers.OperationResult{}, perm("policy %s is not broker-owned; never removed", arn)
		}
		_, err = p.api.DetachUserPolicy(ctx, &iam.DetachUserPolicyInput{UserName: user, PolicyArn: aws.String(arn)})
		if err != nil && !notFound(err) {
			return providers.OperationResult{}, classify("DetachUserPolicy", err)
		}
		p.cleanup(ctx, arn)
		if notFound(err) {
			return noop, nil
		}
		return done, nil
	}
	if notFound(err) {
		return noop, nil
	}
	return done, classify("revoke", err)
}

// cleanup deletes an unattached broker policy and its non-default versions.
// ponytail: best effort; a failure leaves an unattached (powerless) policy
// that Reconcile reports as BROKER_POLICY_ORPHAN for manual removal.
func (p *Provider) cleanup(ctx context.Context, arn string) {
	ents, err := p.api.ListEntitiesForPolicy(ctx, &iam.ListEntitiesForPolicyInput{PolicyArn: aws.String(arn)})
	if err != nil || len(ents.PolicyUsers)+len(ents.PolicyGroups)+len(ents.PolicyRoles) > 0 {
		return
	}
	vs, err := p.api.ListPolicyVersions(ctx, &iam.ListPolicyVersionsInput{PolicyArn: aws.String(arn)})
	if err != nil {
		return
	}
	for _, v := range vs.Versions {
		if !v.IsDefaultVersion {
			if _, err := p.api.DeletePolicyVersion(ctx, &iam.DeletePolicyVersionInput{PolicyArn: aws.String(arn), VersionId: v.VersionId}); err != nil {
				return
			}
		}
	}
	_, _ = p.api.DeletePolicy(ctx, &iam.DeletePolicyInput{PolicyArn: aws.String(arn)})
}

// VerifyRevoke implements providers.Provider.
func (p *Provider) VerifyRevoke(ctx context.Context, op providers.Operation) (providers.Verification, error) {
	st, err := p.read(ctx, op.Target)
	if err != nil {
		return providers.Verification{}, err
	}
	o := st.observed(op.Target)
	return providers.Verification{Present: o.Present, MatchesExpected: !o.Present, Observed: o}, nil
}

// CancelInvitation implements providers.Provider: IAM has no invitations.
func (*Provider) CancelInvitation(context.Context, providers.Operation, string) (providers.OperationResult, error) {
	return providers.OperationResult{}, fmt.Errorf("%w: %w: IAM has no invitations", providers.ErrPermanent, ErrNotImplemented)
}

// Review rebuilds the approval review from live state (the worker's side of
// BuildReview). Same evidence as the API's resources rows gives the same digest.
func (p *Provider) Review(ctx context.Context, t providers.Target, ent domain.Entitlement) (iampolicy.Review, error) {
	e, err := p.edge(t)
	if err != nil {
		return BuildReview(ReviewInput{})
	}
	u, err := p.mustUser(ctx, e, t.PrincipalID)
	if err != nil {
		r, _ := BuildReview(ReviewInput{})
		return r, err
	}
	in := ReviewInput{Edge: e, Entitlement: ent, PolicyDocuments: map[string]string{}, PrincipalARN: aws.ToString(u.Arn),
		PrincipalUniqueID: aws.ToString(u.UserId)}
	switch e.Kind {
	case EdgeUserPolicy:
		_, doc, _, err := p.defaultDocument(ctx, e.PolicyARN)
		if err != nil {
			return BuildReview(ReviewInput{})
		}
		in.PolicyDocuments[PolicyKey(e.Account, e.PolicyARN)] = doc
	case EdgeGroupMember:
		err = p.groupDocuments(ctx, e, in.PolicyDocuments)
	case EdgeRoleAssume:
		r, rerr := p.api.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(e.Role)})
		if err = classify("GetRole", rerr); err == nil {
			in.TrustPolicy, in.RoleARN = decode(r.Role.AssumeRolePolicyDocument), aws.ToString(r.Role.Arn)
			in.RoleMaxSessionSeconds = int64(aws.ToInt32(r.Role.MaxSessionDuration))
		}
	}
	if err != nil {
		r, _ := BuildReview(ReviewInput{})
		return r, err
	}
	r, err := BuildReview(in)
	if err != nil {
		err = fmt.Errorf("%w: %w", providers.ErrPermanent, err)
	}
	return r, err
}

// groupDocuments adds every managed and inline policy of the group.
func (p *Provider) groupDocuments(ctx context.Context, e Edge, docs map[string]string) error {
	var arns []string
	err := pages(ctx, iam.NewListAttachedGroupPoliciesPaginator(p.api, &iam.ListAttachedGroupPoliciesInput{GroupName: aws.String(e.Group)}),
		"ListAttachedGroupPolicies", func(o *iam.ListAttachedGroupPoliciesOutput) {
			for _, a := range o.AttachedPolicies {
				arns = append(arns, aws.ToString(a.PolicyArn))
			}
		})
	if err != nil {
		return err
	}
	for _, arn := range arns {
		_, doc, _, err := p.defaultDocument(ctx, arn)
		if err != nil {
			return err
		}
		docs[PolicyKey(e.Account, arn)] = doc
	}
	inline, err := p.groupInline(ctx, e.Group)
	for name, doc := range inline {
		docs[InlineSourceKey(GroupKey(e.Account, e.Group), name)] = doc
	}
	return err
}

// SimulateCustomPolicy implements iampolicy.Simulator (advisory, matrix I11).
func (p *Provider) SimulateCustomPolicy(ctx context.Context, doc string, actions, resources []string) ([]iampolicy.SimulationResult, error) {
	var out []iampolicy.SimulationResult
	err := pages(ctx, iam.NewSimulateCustomPolicyPaginator(p.api, &iam.SimulateCustomPolicyInput{PolicyInputList: []string{doc},
		ActionNames: actions, ResourceArns: resources}), "SimulateCustomPolicy", func(o *iam.SimulateCustomPolicyOutput) {
		for _, r := range o.EvaluationResults {
			out = append(out, iampolicy.SimulationResult{Action: aws.ToString(r.EvalActionName), Resource: aws.ToString(r.EvalResourceName),
				Decision: string(r.EvalDecision)})
		}
	})
	return out, err
}

// Reconcile implements providers.Provider: read-only checks of broker-owned
// policies (external attachments, extra versions, orphans). Owned edges that
// went missing are found by the worker's readback, which never restores them.
func (p *Provider) Reconcile(ctx context.Context, scope providers.Scope) ([]providers.Difference, error) {
	if scope.ScopeKey != p.account {
		return nil, perm("scope %s is not account %s", scope.ScopeKey, p.account)
	}
	var pols []types.Policy
	err := pages(ctx, iam.NewListPoliciesPaginator(p.api, &iam.ListPoliciesInput{Scope: types.PolicyScopeTypeLocal,
		PathPrefix: aws.String(PolicyPath)}), "ListPolicies", func(o *iam.ListPoliciesOutput) { pols = append(pols, o.Policies...) })
	if err != nil {
		return nil, err
	}
	var out []providers.Difference
	for _, lp := range pols {
		arn := aws.ToString(lp.Arn)
		g, err := p.api.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: lp.Arn})
		if err != nil {
			return out, classify("GetPolicy", err)
		}
		if !brokerOwned(*g.Policy) {
			continue // not ours: never reported as ours, never touched
		}
		diff := func(kind string, attrs map[string]string) {
			attrs["policy_arn"] = arn
			out = append(out, providers.Difference{EdgeKey: PolicyKey(p.account, arn), Kind: kind,
				Observed: providers.ObservedState{Present: true, Attributes: attrs, Hash: hashJSON(attrs), ObservedAt: time.Now().UTC()}})
		}
		ents, err := p.api.ListEntitiesForPolicy(ctx, &iam.ListEntitiesForPolicyInput{PolicyArn: lp.Arn})
		if err != nil {
			return out, classify("ListEntitiesForPolicy", err)
		}
		uid := arn[strings.LastIndex(arn, "-")+1:]
		own, foreign := 0, len(ents.PolicyGroups)+len(ents.PolicyRoles)
		for _, u := range ents.PolicyUsers {
			if fmt.Sprintf("%x", sha256.Sum256([]byte(aws.ToString(u.UserId))))[:8] == uid {
				own++
			} else {
				foreign++
			}
		}
		switch {
		case foreign > 0:
			diff(DriftExternalAttachment, map[string]string{"foreign_attachments": strconv.Itoa(foreign)})
		case own == 0:
			diff(DriftOrphanPolicy, map[string]string{})
		}
		vs, err := p.api.ListPolicyVersions(ctx, &iam.ListPolicyVersionsInput{PolicyArn: lp.Arn})
		if err != nil {
			return out, classify("ListPolicyVersions", err)
		}
		if len(vs.Versions) > 1 {
			diff(DriftExtraPolicyVersions, map[string]string{"versions": strconv.Itoa(len(vs.Versions))})
		}
	}
	return out, nil
}

// DiscoverPageSize is the IAM listing page (MaxItems) of one discovery chunk: a chunk reads one page of users,
// groups, roles or policies plus each item's own reads (inline documents, attachments, members).
const DiscoverPageSize = 20

// discoverCursor is the position of the next chunk: the listing (index into the pass order: users, groups,
// roles, customer managed policies, attached AWS managed policies) and its IAM Marker.
type discoverCursor struct {
	Listing int    `json:"l"`
	Marker  string `json:"m,omitempty"`
}

const discoverListings = 5

// Discover implements providers.Provider: the account, users, groups, roles, customer managed and attached AWS
// managed policies with tags, IDs and review metadata, and every observed attachment/membership edge, one IAM
// listing page per chunk. Read-only.
func (p *Provider) Discover(ctx context.Context, scope providers.Scope, cursor string) ([]providers.Resource, string, error) {
	if scope.ScopeKey != p.account {
		return nil, "", perm("scope %s is not account %s", scope.ScopeKey, p.account)
	}
	var c discoverCursor
	var out []providers.Resource
	if cursor == "" {
		out = append(out, providers.Resource{Key: AccountKey(p.account), Kind: "resource", ProviderIDs: map[string]string{IDName: p.account},
			Tags: map[string]string{}, Metadata: map[string]string{}})
	} else if err := json.Unmarshal([]byte(cursor), &c); err != nil || c.Listing < 0 || c.Listing >= discoverListings {
		return nil, "", perm("unusable discovery cursor")
	}
	page := iamPage{max: aws.Int32(DiscoverPageSize)}
	if c.Marker != "" {
		page.marker = aws.String(c.Marker)
	}
	var err error
	switch c.Listing {
	case 0:
		err = p.discoverUsers(ctx, &page, &out)
	case 1:
		err = p.discoverGroups(ctx, &page, &out)
	case 2:
		err = p.discoverRoles(ctx, &page, &out)
	case 3:
		err = p.discoverPolicies(ctx, &page, &iam.ListPoliciesInput{Scope: types.PolicyScopeTypeLocal}, &out)
	default:
		err = p.discoverPolicies(ctx, &page, &iam.ListPoliciesInput{Scope: types.PolicyScopeTypeAws, OnlyAttached: true}, &out)
	}
	switch {
	case err != nil:
		return nil, "", err
	case page.next != nil:
		c.Marker = *page.next
	case c.Listing+1 < discoverListings:
		c = discoverCursor{Listing: c.Listing + 1}
	default:
		return out, "", nil
	}
	b, _ := json.Marshal(c) // ints and strings: cannot fail
	return out, string(b), nil
}

// iamPage is one listing request (Marker, MaxItems) and, after it, the Marker of the next page (nil: last page).
type iamPage struct {
	marker, next *string
	max          *int32
}

func (pg *iamPage) done(truncated bool, marker *string) {
	if truncated && marker != nil {
		pg.next = marker
	}
}

func idMap(arn, id, name *string) map[string]string {
	return map[string]string{IDARN: aws.ToString(arn), IDUniqueID: aws.ToString(id), IDName: aws.ToString(name)}
}

func edgeResource(e Edge) providers.Resource {
	return providers.Resource{Key: e.Key(), Kind: "edge", ParentKeys: e.ParentKeys(), ProviderIDs: map[string]string{},
		Tags: map[string]string{}, Metadata: map[string]string{}}
}

func inlineJSON(m map[string]string) string {
	b, _ := json.Marshal(m, json.Deterministic(true)) // map of strings: cannot fail
	return string(b)
}

func boundary(b *types.AttachedPermissionsBoundary) string {
	if b == nil {
		return ""
	}
	return aws.ToString(b.PermissionsBoundaryArn)
}

func (p *Provider) discoverUsers(ctx context.Context, pg *iamPage, out *[]providers.Resource) error {
	l, err := p.api.ListUsers(ctx, &iam.ListUsersInput{Marker: pg.marker, MaxItems: pg.max})
	if err != nil {
		return classify("ListUsers", err)
	}
	pg.done(l.IsTruncated, l.Marker)
	for _, lu := range l.Users {
		name := aws.ToString(lu.UserName)
		g, err := p.api.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name)})
		if err != nil {
			return classify("GetUser", err)
		}
		u := g.User
		inline := map[string]string{}
		var pnames []string
		if err := pages(ctx, iam.NewListUserPoliciesPaginator(p.api, &iam.ListUserPoliciesInput{UserName: u.UserName}), "ListUserPolicies",
			func(o *iam.ListUserPoliciesOutput) { pnames = append(pnames, o.PolicyNames...) }); err != nil {
			return err
		}
		for _, pn := range pnames {
			d, err := p.api.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: u.UserName, PolicyName: aws.String(pn)})
			if err != nil {
				return classify("GetUserPolicy", err)
			}
			inline[pn] = decode(d.PolicyDocument)
		}
		*out = append(*out, providers.Resource{Key: UserKey(p.account, name), Kind: "resource", ProviderIDs: idMap(u.Arn, u.UserId, u.UserName),
			Tags: tagMap(u.Tags), Metadata: map[string]string{MetaPath: aws.ToString(u.Path), MetaInlinePolicies: inlineJSON(inline),
				MetaPermissionsBoundary: boundary(u.PermissionsBoundary)}})
		arns, err := p.userPolicies(ctx, name)
		if err != nil {
			return err
		}
		for _, arn := range arns {
			*out = append(*out, edgeResource(Edge{Account: p.account, Kind: EdgeUserPolicy, User: name, PolicyARN: arn}))
		}
	}
	return nil
}

func (p *Provider) groupInline(ctx context.Context, group string) (map[string]string, error) {
	inline := map[string]string{}
	var names []string
	if err := pages(ctx, iam.NewListGroupPoliciesPaginator(p.api, &iam.ListGroupPoliciesInput{GroupName: aws.String(group)}), "ListGroupPolicies",
		func(o *iam.ListGroupPoliciesOutput) { names = append(names, o.PolicyNames...) }); err != nil {
		return nil, err
	}
	for _, n := range names {
		d, err := p.api.GetGroupPolicy(ctx, &iam.GetGroupPolicyInput{GroupName: aws.String(group), PolicyName: aws.String(n)})
		if err != nil {
			return nil, classify("GetGroupPolicy", err)
		}
		inline[n] = decode(d.PolicyDocument)
	}
	return inline, nil
}

func (p *Provider) discoverGroups(ctx context.Context, pg *iamPage, out *[]providers.Resource) error {
	l, err := p.api.ListGroups(ctx, &iam.ListGroupsInput{Marker: pg.marker, MaxItems: pg.max})
	if err != nil {
		return classify("ListGroups", err)
	}
	pg.done(l.IsTruncated, l.Marker)
	for _, g := range l.Groups {
		name := aws.ToString(g.GroupName)
		inline, err := p.groupInline(ctx, name)
		if err != nil {
			return err
		}
		*out = append(*out, providers.Resource{Key: GroupKey(p.account, name), Kind: "resource", ProviderIDs: idMap(g.Arn, g.GroupId, g.GroupName),
			Tags: map[string]string{}, Metadata: map[string]string{MetaPath: aws.ToString(g.Path), MetaInlinePolicies: inlineJSON(inline)}})
		if err := pages(ctx, iam.NewGetGroupPaginator(p.api, &iam.GetGroupInput{GroupName: g.GroupName}), "GetGroup", func(o *iam.GetGroupOutput) {
			for _, u := range o.Users {
				*out = append(*out, edgeResource(Edge{Account: p.account, Kind: EdgeGroupMember, Group: name, User: aws.ToString(u.UserName)}))
			}
		}); err != nil {
			return err
		}
		if err := pages(ctx, iam.NewListAttachedGroupPoliciesPaginator(p.api, &iam.ListAttachedGroupPoliciesInput{GroupName: g.GroupName}),
			"ListAttachedGroupPolicies", func(o *iam.ListAttachedGroupPoliciesOutput) {
				for _, a := range o.AttachedPolicies {
					*out = append(*out, edgeResource(Edge{Account: p.account, Kind: EdgeGroupPolicy, Group: name, PolicyARN: aws.ToString(a.PolicyArn)}))
				}
			}); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) discoverRoles(ctx context.Context, pg *iamPage, out *[]providers.Resource) error {
	l, err := p.api.ListRoles(ctx, &iam.ListRolesInput{Marker: pg.marker, MaxItems: pg.max})
	if err != nil {
		return classify("ListRoles", err)
	}
	pg.done(l.IsTruncated, l.Marker)
	for _, lr := range l.Roles {
		name := aws.ToString(lr.RoleName)
		g, err := p.api.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
		if err != nil {
			return classify("GetRole", err)
		}
		r := g.Role
		inline := map[string]string{}
		var pnames []string
		if err := pages(ctx, iam.NewListRolePoliciesPaginator(p.api, &iam.ListRolePoliciesInput{RoleName: r.RoleName}), "ListRolePolicies",
			func(o *iam.ListRolePoliciesOutput) { pnames = append(pnames, o.PolicyNames...) }); err != nil {
			return err
		}
		for _, pn := range pnames {
			d, err := p.api.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: r.RoleName, PolicyName: aws.String(pn)})
			if err != nil {
				return classify("GetRolePolicy", err)
			}
			inline[pn] = decode(d.PolicyDocument)
		}
		*out = append(*out, providers.Resource{Key: RoleKey(p.account, name), Kind: "resource", ProviderIDs: idMap(r.Arn, r.RoleId, r.RoleName),
			Tags: tagMap(r.Tags), Metadata: map[string]string{MetaPath: aws.ToString(r.Path), MetaInlinePolicies: inlineJSON(inline),
				MetaTrustPolicy: decode(r.AssumeRolePolicyDocument), MetaMaxSessionSeconds: strconv.Itoa(int(aws.ToInt32(r.MaxSessionDuration))),
				MetaPermissionsBoundary: boundary(r.PermissionsBoundary)}})
		if err := pages(ctx, iam.NewListAttachedRolePoliciesPaginator(p.api, &iam.ListAttachedRolePoliciesInput{RoleName: r.RoleName}),
			"ListAttachedRolePolicies", func(o *iam.ListAttachedRolePoliciesOutput) {
				for _, a := range o.AttachedPolicies {
					*out = append(*out, edgeResource(Edge{Account: p.account, Kind: EdgeRolePolicy, Role: name, PolicyARN: aws.ToString(a.PolicyArn)}))
				}
			}); err != nil {
			return err
		}
	}
	return nil
}

// discoverPolicies reads one page of the policy listing in (customer managed, or the AWS managed ones attached
// somewhere in the account). ponytail: unattached AWS managed policies are not discovered (one
// GetPolicyVersion each for ~1300 policies); add a configured allow-list when a catalog needs one.
func (p *Provider) discoverPolicies(ctx context.Context, pg *iamPage, in *iam.ListPoliciesInput, out *[]providers.Resource) error {
	in.Marker, in.MaxItems = pg.marker, pg.max
	l, err := p.api.ListPolicies(ctx, in)
	if err != nil {
		return classify("ListPolicies", err)
	}
	pg.done(l.IsTruncated, l.Marker)
	for _, lp := range l.Policies {
		arn := aws.ToString(lp.Arn)
		pol, doc, ok, err := p.defaultDocument(ctx, arn)
		if err != nil {
			return err
		}
		if !ok {
			continue // deleted since listing
		}
		*out = append(*out, providers.Resource{Key: PolicyKey(p.account, arn), Kind: "resource", ProviderIDs: idMap(pol.Arn, pol.PolicyId, pol.PolicyName),
			Tags: tagMap(pol.Tags), Metadata: map[string]string{MetaPath: aws.ToString(pol.Path), MetaPolicyDocument: doc,
				MetaPolicyDefaultVersion: aws.ToString(pol.DefaultVersionId), MetaBrokerOwned: strconv.FormatBool(brokerOwned(pol))}})
	}
	return nil
}
