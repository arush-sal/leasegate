package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// topicRequestCreated notifies approvers of a new pending request (CORE-004 portal).
const topicRequestCreated = "request.created"

// createBody is everything a caller may say about a new request. Resource
// keys, ownership, actor and status are server-derived (T-31).
type createBody struct {
	Provider        string             `json:"provider"`
	EdgeKey         string             `json:"edge_key"`
	Entitlement     policy.Entitlement `json:"entitlement"`
	DurationSeconds *int64             `json:"duration_seconds"` // nil = default (6h; emergency 3600 s)
	Reason          string             `json:"reason"`
	BeneficiaryID   *uuid.UUID         `json:"beneficiary_id"` // nil = self; another identity needs admin (ID-004)
	TemplateID      string             `json:"template_id"`    // emergency only: an emergency catalog item (Phase 5, workstream A)
}

func (b createBody) validate() error {
	bad := func(msg string) error { return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "%s", msg) }
	switch {
	case !slices.Contains(domain.ProviderKinds, domain.ProviderKind(b.Provider)):
		return bad("unknown provider")
	case b.EdgeKey == "" || len(b.EdgeKey) > 512 || strings.ContainsAny(b.EdgeKey, " \t\r\n"):
		return bad("edge_key must be 1-512 characters without whitespace")
	case b.Entitlement.Kind == "" || b.Entitlement.Permission == "" || len(b.Entitlement.Kind) > 128 || len(b.Entitlement.Permission) > 128:
		return bad("entitlement kind and permission required")
	case b.Entitlement.IAM != nil && b.Provider != string(domain.ProviderAWS):
		return bad("entitlement.iam is only for provider aws")
	case b.Entitlement.EKS != nil && !isEKS(b.Provider):
		return bad("entitlement.eks is only for provider eks")
	case b.Entitlement.GitHub != nil && !isGitHub(b.Provider):
		return bad("entitlement.github is only for provider github")
	case len(b.Reason) > 2000:
		return bad("reason too long")
	case b.DurationSeconds != nil && *b.DurationSeconds <= 0:
		return bad("duration_seconds must be positive")
	}
	return nil
}

// scopeKeys derives an edge's canonical parent keys from the resources table
// (T-31). An AWS IAM or EKS association edge need not exist yet: without a
// row its parents come from the key grammar (awsiam/eks Edge.ParentKeys). Any other unknown edge keeps
// only its own key so the guard reports OWNERSHIP_UNKNOWN for it; a provider
// mismatch is a caller error.
func (s *server) scopeKeys(ctx context.Context, provider, edgeKey string) ([]string, error) {
	row, err := db.New(s.d.Store.Pool).ResourceByKey(ctx, edgeKey)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || (err == nil && row.Kind != "edge"):
		if e, perr := awsiam.ParseEdgeKey(edgeKey); isAWS(provider) && perr == nil {
			return e.ParentKeys(), nil
		}
		if e, perr := eks.ParseEdgeKey(edgeKey); isEKS(provider) && perr == nil {
			return e.ParentKeys(), nil
		}
		if e, perr := github.ParseEdgeKey(edgeKey); isGitHub(provider) && perr == nil {
			return e.ParentKeys(), nil
		}
		return []string{edgeKey}, nil
	case err != nil:
		return nil, err
	case row.Provider != provider:
		return nil, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "provider %q does not match the resource", provider)
	}
	return row.ParentKeys, nil
}

// beneficiary resolves the beneficiary identity; nil or self is the actor.
func (s *server) beneficiary(ctx context.Context, p session.Principal, id *uuid.UUID) (uuid.UUID, policy.Principal, error) {
	if id == nil || *id == p.IdentityID {
		return p.IdentityID, policy.Principal{GoogleSub: p.Subject}, nil
	}
	ident, err := db.New(s.d.Store.Pool).GetIdentity(ctx, *id)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || (err == nil && ident.Status != "active"):
		return uuid.Nil, policy.Principal{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "unknown beneficiary")
	case err != nil:
		return uuid.Nil, policy.Principal{}, err
	}
	return ident.ID, policy.Principal{GoogleSub: ident.Subject}, nil
}

func (s *server) subject(ctx context.Context, id uuid.UUID) (string, error) {
	ident, err := db.New(s.d.Store.Pool).GetIdentity(ctx, id)
	return ident.Subject, found(err)
}

func scopeHash(provider, edgeKey string, keys []string, ent domain.Entitlement, beneficiary uuid.UUID, seconds int64) string {
	return domain.ApprovedDiffHash(domain.Scope{Provider: domain.ProviderKind(provider), EdgeKey: edgeKey, ResourceKeys: keys,
		Entitlement: ent, BeneficiaryID: beneficiary}, seconds)
}

func (s *server) createRequest(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	return s.create(w, r, p, false)
}

func (s *server) createEmergencyGrant(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	return s.create(w, r, p, true)
}

// create handles POST /requests and POST /admin/emergency-grants. The
// request is PENDING_APPROVAL, or APPROVED with a PLANNED grant and a
// provision job when policy needs no approval or it is an emergency.
func (s *server) create(w http.ResponseWriter, r *http.Request, p session.Principal, emergency bool) error {
	var b createBody
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	typ := "request.create"
	if emergency {
		typ = "emergency.create"
	}
	acc, err := s.submit(r.Context(), p, newOp(r, p, typ, raw), b, emergency)
	return respond(w, acc, err)
}

// respond writes an accepted write's 202.
func respond(w http.ResponseWriter, acc accepted, err error) error {
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusAccepted, acc)
	return nil
}

// submit is the request create path shared by the portal and channels.Core.
func (s *server) submit(ctx context.Context, p session.Principal, o op, b createBody, emergency bool) (accepted, error) {
	if err := b.validate(); err != nil {
		return accepted{}, err
	}
	action, kind, typ := policy.ActionRequestCreate, domain.ActorUser, o.typ
	duration := int64(s.d.DefaultDuration.Seconds())
	if emergency {
		action, kind, duration = policy.ActionEmergencyCreate, domain.ActorAdmin, 3600
	}
	if o.extends != nil {
		action = policy.ActionExtensionCreate
	}
	if b.DurationSeconds != nil {
		duration = *b.DurationSeconds
	}
	if acc, done, err := s.replayed(ctx, o); done || err != nil {
		return acc, err
	}
	benID, ben, err := s.beneficiary(ctx, p, b.BeneficiaryID)
	if err != nil {
		return accepted{}, err
	}
	keys, err := s.scopeKeys(ctx, b.Provider, b.EdgeKey)
	if err != nil {
		return accepted{}, err
	}
	var iam *policy.IAMContext
	if isAWS(b.Provider) {
		rv, err := s.iamReview(ctx, db.New(s.d.Store.Pool), b.EdgeKey, domain.Entitlement(b.Entitlement), benID)
		if err != nil {
			return accepted{}, err
		}
		iam = &policy.IAMContext{Review: rv}
	}
	if isEKS(b.Provider) {
		if _, err := s.eksCheck(ctx, db.New(s.d.Store.Pool), b.EdgeKey, domain.Entitlement(b.Entitlement), benID); err != nil {
			return accepted{}, err
		}
	}
	if isGitHub(b.Provider) {
		if _, err := s.githubCheck(ctx, db.New(s.d.Store.Pool), b.EdgeKey, domain.Entitlement(b.Entitlement), benID); err != nil {
			return accepted{}, err
		}
	}
	recent := 0
	if emergency {
		if err := s.checkTemplate(ctx, b, benID); err != nil {
			return accepted{}, err
		}
		if recent, err = s.recentEmergencies(ctx, db.New(s.d.Store.Pool), benID); err != nil {
			return accepted{}, err
		}
	}
	d, err := s.d.Authz.Authorize(ctx, p.Actor(), policy.Request{Action: action, Provider: b.Provider, ResourceKeys: keys,
		EdgeKey: b.EdgeKey, Entitlement: b.Entitlement, DurationSeconds: duration, Reason: b.Reason, Beneficiary: ben, IAM: iam,
		EmergencyRecent: recent, CatalogID: s.catalogID(ctx, b, benID)})
	if emergency { // FLOW-004 Go cap, independent of OPA
		err = errors.Join(err, guard.CheckEmergency(time.Duration(duration)*time.Second, recent, s.d.EmergencyMaxPerDay))
	}
	if err != nil {
		return accepted{}, s.denied(ctx, o, p, kind, d, err, "identity", p.IdentityID, typ)
	}
	keys = d.Input.Resource.ResourceKeys // canonical, as the guard saw them
	status := domain.RequestPendingApproval
	if emergency || !d.RequiresApproval {
		status = domain.RequestApproved
	}
	ent := domain.Entitlement(b.Entitlement)
	return s.commitAcc(ctx, o, func(ctx context.Context, tx pgx.Tx, q *db.Queries) (accepted, error) {
		if emergency { // recount under the beneficiary lock: concurrent emergencies cannot both pass the cap
			if _, err := q.LockIdentity(ctx, benID); err != nil {
				return accepted{}, err
			}
			n, err := s.recentEmergencies(ctx, q, benID)
			if err != nil {
				return accepted{}, err
			}
			if n != recent { // OPA evaluated its cap with a stale count; the client resubmits for a fresh decision
				return accepted{}, errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "a concurrent emergency request changed the daily count; resubmit")
			}
			if err := guard.CheckEmergency(time.Duration(duration)*time.Second, n, s.d.EmergencyMaxPerDay); err != nil {
				return accepted{}, err
			}
		}
		rec := d.Record(&p.IdentityID, nil)
		if err := audit.RecordDecision(ctx, q, rec); err != nil {
			return accepted{}, err
		}
		entJSON, err := json.Marshal(ent)
		if err != nil {
			return accepted{}, err
		}
		approvers := []string{}
		var deadline *time.Time
		if status == domain.RequestPendingApproval {
			approvers = nonNil(d.RequiredApprovers)
			deadline = ptrTo(s.d.Now().Add(s.d.ApprovalTimeout)) // FLOW-002: TIMED_OUT by the approval sweep
		}
		var template *string
		if b.TemplateID != "" {
			template = &b.TemplateID
		}
		req, err := q.InsertRequest(ctx, db.InsertRequestParams{
			RequesterID: p.IdentityID, BeneficiaryID: benID, SourceChannel: o.sourceChannel(), ExternalEventID: o.externalID, Provider: b.Provider, EdgeKey: b.EdgeKey,
			Entitlement: entJSON, ScopeHash: scopeHash(b.Provider, b.EdgeKey, keys, ent, benID, duration),
			DurationSeconds: duration, Reason: b.Reason, Emergency: emergency, Status: string(status),
			RequiredApprovers: approvers, DecisionID: &rec.ID, ApprovalExpiresAt: deadline, ExtendsGrantID: o.extends,
			TemplateID: template,
		})
		if err != nil {
			return accepted{}, err
		}
		e := s.event(o, p, kind, "request", req.ID, "request.created")
		if emergency {
			e.Action = "request.emergency_created"
		}
		if o.extends != nil {
			e.Action = "request.extension_created"
		}
		e.After, e.DecisionID, e.Reason = viewRequest(req), &rec.ID, b.Reason
		if _, err := audit.Append(ctx, q, e); err != nil {
			return accepted{}, err
		}
		acc := accepted{Status: req.Status, RequestID: &req.ID}
		topic := topicRequestCreated
		if status == domain.RequestApproved {
			g, err := s.startGrant(ctx, tx, q, o, p, kind, req, duration, keys, &rec.ID)
			if err != nil {
				return accepted{}, err
			}
			acc.Status, acc.GrantID = g.State, &g.ID
			if emergency {
				topic = audit.TopicEmergencyCreated
			} else {
				topic = audit.TopicRequestDecided
			}
		}
		_, err = audit.Emit(ctx, q, audit.Message{Topic: topic, Key: req.ID.String(),
			Payload: map[string]any{"request_id": req.ID, "status": req.Status, "required_approvers": approvers, "emergency": emergency}})
		return acc, err
	})
}

// catalogID names the catalog item whose request edge for the beneficiary is
// exactly this request ("" if none): it selects approver_groups_by_catalog.
func (s *server) catalogID(ctx context.Context, b createBody, beneficiary uuid.UUID) string {
	if !isAWS(b.Provider) || len(s.d.Catalog) == 0 {
		return ""
	}
	user, err := awsPrincipal(ctx, db.New(s.d.Store.Pool), beneficiary)
	if err != nil {
		return ""
	}
	for _, it := range s.d.Catalog {
		edge, ent, ok := iamRequestEdge(it.TargetKey, user)
		if ok && !it.Emergency && edge == b.EdgeKey && ent.Kind == b.Entitlement.Kind && ent.Permission == b.Entitlement.Permission {
			return it.ID
		}
	}
	return ""
}

func (s *server) recentEmergencies(ctx context.Context, q *db.Queries, beneficiary uuid.UUID) (int, error) {
	n, err := q.CountRecentEmergency(ctx, db.CountRecentEmergencyParams{BeneficiaryID: beneficiary, Since: s.d.Now().Add(-24 * time.Hour)})
	return int(n), err
}

// checkTemplate: a template_id must name an emergency catalog template
// whose request edge for the beneficiary is exactly the requested one.
// ponytail: template_id stays optional for edges outside the aws catalog (mock, github).
func (s *server) checkTemplate(ctx context.Context, b createBody, beneficiary uuid.UUID) error {
	if b.TemplateID == "" {
		return nil
	}
	bad := errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "template_id must name an emergency template for this edge")
	i := slices.IndexFunc(s.d.Catalog, func(it CatalogItem) bool { return it.ID == b.TemplateID && it.Emergency })
	if i < 0 {
		return bad
	}
	it := s.d.Catalog[i]
	user, err := awsPrincipal(ctx, db.New(s.d.Store.Pool), beneficiary)
	if err != nil {
		return err
	}
	edge, ent, ok := iamRequestEdge(it.TargetKey, user)
	if !ok || it.Provider != b.Provider || edge != b.EdgeKey || ent.Kind != b.Entitlement.Kind || ent.Permission != b.Entitlement.Permission {
		return bad
	}
	return nil
}

// startGrant inserts the PLANNED grant for an approved request with its
// approved diff hash, audits it, emits grant.state_changed and enqueues the
// provision job, all in the caller's transaction.
func (s *server) startGrant(ctx context.Context, tx pgx.Tx, q *db.Queries, o op, p session.Principal, kind domain.ActorKind,
	req db.Request, approved int64, keys []string, decisionID *uuid.UUID) (db.Grant, error) {
	var ent domain.Entitlement
	if err := json.Unmarshal(req.Entitlement, &ent); err != nil {
		return db.Grant{}, err
	}
	g, err := q.InsertGrant(ctx, db.InsertGrantParams{RequestID: req.ID, Provider: req.Provider, EdgeKey: req.EdgeKey,
		Entitlement: req.Entitlement, ApprovedDurationSeconds: approved, Emergency: req.Emergency,
		ApprovedDiffHash: scopeHash(req.Provider, req.EdgeKey, keys, ent, req.BeneficiaryID, approved)})
	if err != nil {
		return db.Grant{}, err
	}
	e := s.event(o, p, kind, "grant", g.ID, "grant.planned")
	e.After, e.DecisionID = viewGrant(g), decisionID
	if _, err := audit.Append(ctx, q, e); err != nil {
		return db.Grant{}, err
	}
	if err := emitGrant(ctx, q, g); err != nil {
		return db.Grant{}, err
	}
	if _, err := s.d.Jobs.InsertTx(ctx, tx, jobs.ProvisionArgs{GrantID: g.ID}, nil); err != nil {
		return db.Grant{}, err
	}
	return g, nil
}

func emitGrant(ctx context.Context, q *db.Queries, g db.Grant) error {
	_, err := audit.Emit(ctx, q, audit.Message{Topic: audit.TopicGrantStateChanged, Key: g.ID.String(),
		Payload: map[string]any{"grant_id": g.ID, "request_id": g.RequestID, "state": g.State, "reason_code": g.ReasonCode}})
	return err
}

// visibleRequest loads a request the principal may see: requester,
// beneficiary or a privileged reader. Anything else is NOT_FOUND.
func (s *server) visibleRequest(ctx context.Context, p session.Principal, id uuid.UUID) (db.Request, error) {
	req, err := db.New(s.d.Store.Pool).GetRequest(ctx, id)
	if err != nil {
		return db.Request{}, found(err)
	}
	if !privileged(p) && req.RequesterID != p.IdentityID && req.BeneficiaryID != p.IdentityID {
		return db.Request{}, domain.ErrNotFound
	}
	return req, nil
}

func (s *server) listRequests(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	limit, before, err := paging(r)
	if err != nil {
		return err
	}
	arg := db.ListRequestsParams{Before: before, Lim: limit}
	if !privileged(p) {
		arg.IdentityID = &p.IdentityID
	}
	if st := r.URL.Query().Get("status"); st != "" {
		if !slices.Contains(domain.RequestStates, domain.RequestState(st)) {
			return errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "unknown status")
		}
		arg.Status = &st
	}
	rows, err := db.New(s.d.Store.Pool).ListRequests(r.Context(), arg)
	if err != nil {
		return err
	}
	page := newPage(rows, limit, viewRequest, func(r db.Request) uuid.UUID { return r.ID })
	if err := enrichIdentityEmails(r.Context(), db.New(s.d.Store.Pool), page.Items, nil, nil); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, page)
	return nil
}

func (s *server) getRequest(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	req, err := s.visibleRequest(ctx, p, id)
	if err != nil {
		return err
	}
	v := viewRequest(req)
	q := db.New(s.d.Store.Pool)
	if a, err := q.GetApprovalByRequest(ctx, id); err == nil {
		v.Approval = viewApproval(a)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if g, err := q.GetGrantByRequest(ctx, id); err == nil {
		v.GrantID = &g.ID
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if isAWS(req.Provider) {
		// The review as it would be acknowledged now; absent when it cannot be built.
		if rv, err := s.requestReview(ctx, q, req); err == nil {
			v.IAMReview = &rv
		}
	}
	if isEKS(req.Provider) {
		if rv, err := requestEKSReview(ctx, q, req); err == nil {
			v.EKSReview = rv
		}
	}
	if isGitHub(req.Provider) {
		var ent domain.Entitlement
		if err := json.Unmarshal(req.Entitlement, &ent); err != nil {
			return err
		}
		rv, err := s.githubCheck(ctx, q, req.EdgeKey, ent, req.BeneficiaryID)
		if err != nil {
			return err
		}
		v.GitHubReview = &rv
	}
	views := []requestView{v}
	if err := enrichIdentityEmails(ctx, q, views, nil, nil); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, views[0])
	return nil
}

// requestReview rebuilds a stored aws request's IAM review from current evidence.
func (s *server) requestReview(ctx context.Context, q *db.Queries, req db.Request) (iampolicy.Review, error) {
	var ent domain.Entitlement
	if err := json.Unmarshal(req.Entitlement, &ent); err != nil {
		return iampolicy.Review{}, err
	}
	return s.iamReview(ctx, q, req.EdgeKey, ent, req.BeneficiaryID)
}

type decisionBody struct {
	Version                 int32  `json:"version"`
	ApprovedDurationSeconds int64  `json:"approved_duration_seconds"` // approve only; 0 = as requested
	Reason                  string `json:"reason"`
	// AcknowledgedReviewDigest is the iam_review.digest the approver saw (approve, provider aws).
	AcknowledgedReviewDigest string `json:"acknowledged_review_digest"`
}

func (s *server) approveRequest(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	return s.decideRequest(w, r, p, policy.ActionApprovalApprove)
}

func (s *server) rejectRequest(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	return s.decideRequest(w, r, p, policy.ActionApprovalReject)
}

// decideRequest approves or rejects a PENDING_APPROVAL request at the
// caller's version. Approval creates the PLANNED grant and provision job.
func (s *server) decideRequest(w http.ResponseWriter, r *http.Request, p session.Principal, action policy.Action) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b decisionBody
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	acc, err := s.decide(r.Context(), p, newOp(r, p, decisionType(action), raw), id, b, action)
	return respond(w, acc, err)
}

func decisionType(action policy.Action) string {
	if action == policy.ActionApprovalReject {
		return "request.reject"
	}
	return "request.approve"
}

// decide is the approve/reject path shared by the portal and channels.Core.
func (s *server) decide(ctx context.Context, p session.Principal, o op, id uuid.UUID, b decisionBody, action policy.Action) (accepted, error) {
	ev, typ, decision, audited := domain.EventApprove, o.typ, "APPROVE", "request.approved"
	if action == policy.ActionApprovalReject {
		ev, decision, audited = domain.EventReject, "REJECT", "request.rejected"
		if strings.TrimSpace(b.Reason) == "" { // FLOW-002: the requester must see why
			return accepted{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "a rejection reason is required")
		}
	}
	if b.ApprovedDurationSeconds < 0 {
		return accepted{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "approved_duration_seconds must be positive")
	}
	if acc, done, err := s.replayed(ctx, o); done || err != nil {
		return acc, err
	}
	req, err := s.visibleRequest(ctx, p, id)
	if err != nil {
		return accepted{}, err
	}
	if err := precheck(req.Version, b.Version, func() error {
		_, err := domain.NextRequest(domain.RequestState(req.Status), ev, domain.ActorUser)
		return err
	}); err != nil {
		return accepted{}, err
	}
	requesterSub, err := s.subject(ctx, req.RequesterID)
	if err != nil {
		return accepted{}, err
	}
	beneficiarySub, err := s.subject(ctx, req.BeneficiaryID)
	if err != nil {
		return accepted{}, err
	}
	keys, err := s.scopeKeys(ctx, req.Provider, req.EdgeKey)
	if err != nil {
		return accepted{}, err
	}
	var ent domain.Entitlement
	if err := json.Unmarshal(req.Entitlement, &ent); err != nil {
		return accepted{}, err
	}
	// Approval must not silently widen the request: the canonical scope must still hash the same.
	if scopeHash(req.Provider, req.EdgeKey, keys, ent, req.BeneficiaryID, req.DurationSeconds) != req.ScopeHash {
		return accepted{}, errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "the requested scope changed since submission; resubmit")
	}
	approved := b.ApprovedDurationSeconds
	if approved == 0 {
		approved = req.DurationSeconds
	}
	// IAM-003: an aws approval binds the review rebuilt now; broader or
	// unverified scope needs the approver to acknowledge exactly its digest.
	var iam *policy.IAMContext
	if isAWS(req.Provider) && action == policy.ActionApprovalApprove {
		rv, err := s.iamReview(ctx, db.New(s.d.Store.Pool), req.EdgeKey, ent, req.BeneficiaryID)
		if err != nil {
			return accepted{}, err
		}
		acked := b.AcknowledgedReviewDigest != "" && b.AcknowledgedReviewDigest == rv.Digest
		if (b.AcknowledgedReviewDigest != "" && !acked) || (rv.RequiresAck && !acked) {
			return accepted{}, errf(http.StatusConflict, domain.ErrCodeBroaderScopeRequiresAck,
				"acknowledge the current IAM review (acknowledged_review_digest = %s)", rv.Digest)
		}
		iam = &policy.IAMContext{Review: rv, Acknowledged: acked && rv.RequiresAck}
	} else if b.AcknowledgedReviewDigest != "" && (!isGitHub(req.Provider) || action != policy.ActionApprovalApprove) {
		return accepted{}, errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "acknowledged_review_digest is only for approving an aws or github request")
	}
	// An eks approval re-runs the hard checks: the allowlist, mapping or
	// observed associations may have changed since submission.
	if isEKS(req.Provider) && action == policy.ActionApprovalApprove {
		if _, err := s.eksCheck(ctx, db.New(s.d.Store.Pool), req.EdgeKey, ent, req.BeneficiaryID); err != nil {
			return accepted{}, err
		}
	}
	var githubRV *githubReview
	if isGitHub(req.Provider) && action == policy.ActionApprovalApprove {
		rv, err := s.githubCheck(ctx, db.New(s.d.Store.Pool), req.EdgeKey, ent, req.BeneficiaryID)
		if err != nil {
			return accepted{}, err
		}
		githubRV = &rv
		acked := b.AcknowledgedReviewDigest != "" && b.AcknowledgedReviewDigest == rv.Digest
		if (b.AcknowledgedReviewDigest != "" && !acked) || (rv.RequiresAck && !acked) {
			return accepted{}, errf(http.StatusConflict, domain.ErrCodeBroaderScopeRequiresAck, "acknowledge the current GitHub review (acknowledged_review_digest = %s)", rv.Digest)
		}
	}
	d, err := s.d.Authz.AuthorizeApproval(ctx, p.Actor(), policy.Approval{
		Action: action, RequestID: req.ID.String(), RequesterSub: requesterSub, BeneficiarySub: beneficiarySub,
		RequiredApprovers: req.RequiredApprovers, Provider: req.Provider, ResourceKeys: keys, EdgeKey: req.EdgeKey,
		Entitlement: policy.Entitlement(ent), RequestedDurationSeconds: req.DurationSeconds, ApprovedDurationSeconds: approved,
		Reason: b.Reason, IAM: iam,
	})
	if err != nil {
		return accepted{}, s.denied(ctx, o, p, domain.ActorUser, d, err, "request", req.ID, typ)
	}
	return s.commitAcc(ctx, o, func(ctx context.Context, tx pgx.Tx, q *db.Queries) (accepted, error) {
		cur, err := q.GetRequestForUpdate(ctx, req.ID)
		if err != nil {
			return accepted{}, err
		}
		if decision == "APPROVE" && cur.ApprovalExpiresAt != nil && !s.d.Now().Before(*cur.ApprovalExpiresAt) {
			return accepted{}, errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "the approval deadline has passed")
		}
		rec := d.Record(&p.IdentityID, nil)
		if err := audit.RecordDecision(ctx, q, rec); err != nil {
			return accepted{}, err
		}
		patch := postgres.RequestPatch{}
		ap := db.InsertApprovalParams{RequestID: req.ID, ApproverID: p.IdentityID, Decision: decision, RequestVersion: b.Version,
			DecisionID: &rec.ID, PolicyRevision: d.PolicyRevision}
		if iam != nil {
			ap.IamReviewDigest, ap.BroaderScopeAcknowledged = &iam.Review.Digest, iam.Acknowledged
		}
		if githubRV != nil && githubRV.TeamScopeDigest != "" {
			// The review digest column binds the approved team scope for the worker.
			ap.IamReviewDigest, ap.BroaderScopeAcknowledged = &githubRV.TeamScopeDigest, githubRV.RequiresAck
		}
		if action == policy.ActionApprovalReject {
			patch.StatusReason, ap.RejectionReason = &b.Reason, &b.Reason
		} else {
			ap.ApprovedDurationSeconds = &approved
		}
		upd, err := postgres.TransitionRequest(ctx, q, req.ID, b.Version, ev, domain.ActorUser, patch)
		if err != nil {
			return accepted{}, err
		}
		if _, err := q.InsertApproval(ctx, ap); err != nil {
			return accepted{}, err
		}
		e := s.event(o, p, domain.ActorUser, "request", req.ID, audited)
		after := viewRequest(upd)
		after.GitHubReview = githubRV
		e.Before, e.After, e.DecisionID, e.Reason = viewRequest(cur), after, &rec.ID, b.Reason
		if _, err := audit.Append(ctx, q, e); err != nil {
			return accepted{}, err
		}
		if _, err := audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRequestDecided, Key: req.ID.String(),
			Payload: map[string]any{"request_id": req.ID, "decision": decision, "status": upd.Status, "reason": b.Reason}}); err != nil {
			return accepted{}, err
		}
		acc := accepted{Status: upd.Status, RequestID: &upd.ID}
		if decision == "APPROVE" {
			g, err := s.startGrant(ctx, tx, q, o, p, domain.ActorUser, upd, approved, keys, &rec.ID)
			if err != nil {
				return accepted{}, err
			}
			acc.Status, acc.GrantID = g.State, &g.ID
		}
		return acc, nil
	})
}

// precheck rejects a stale version or an illegal transition before any
// policy evaluation (409); the conditional UPDATE re-checks both in the tx.
func precheck(stored, given int32, legal func() error) error {
	if stored != given {
		return errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "version %d is stale; current is %d", given, stored)
	}
	if err := legal(); err != nil {
		return errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "the operation is not allowed in the current state")
	}
	return nil
}

type cancelBody struct {
	Version int32  `json:"version"`
	Reason  string `json:"reason"`
}

// cancelRequest cancels a pending or approved request (requester or admin).
// An approved request's grant is cancelled before provisioning or rolled
// back while invited/verifying; a provisioning or active grant is a 409
// (surrender it instead). Pure privilege reduction: no policy decision.
func (s *server) cancelRequest(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b cancelBody
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	ctx := r.Context()
	o := newOp(r, p, "request.cancel", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	req, err := db.New(s.d.Store.Pool).GetRequest(ctx, id)
	if err != nil {
		return found(err)
	}
	kind := domain.ActorUser
	if req.RequesterID != p.IdentityID {
		if !p.Has(domain.RoleAdmin) {
			return domain.ErrNotFound
		}
		kind = domain.ActorAdmin
	}
	if err := precheck(req.Version, b.Version, func() error {
		_, err := domain.NextRequest(domain.RequestState(req.Status), domain.EventCancel, kind)
		return err
	}); err != nil {
		return err
	}
	var reason *string
	if strings.TrimSpace(b.Reason) != "" {
		reason = &b.Reason
	}
	return s.commit(ctx, w, o, func(ctx context.Context, tx pgx.Tx, q *db.Queries) (accepted, error) {
		cur, err := q.GetRequestForUpdate(ctx, id)
		if err != nil {
			return accepted{}, err
		}
		upd, err := postgres.TransitionRequest(ctx, q, id, b.Version, domain.EventCancel, kind, postgres.RequestPatch{StatusReason: reason})
		if err != nil {
			return accepted{}, err
		}
		e := s.event(o, p, kind, "request", id, "request.cancelled")
		e.Before, e.After, e.Reason = viewRequest(cur), viewRequest(upd), b.Reason
		if _, err := audit.Append(ctx, q, e); err != nil {
			return accepted{}, err
		}
		acc := accepted{Status: upd.Status, RequestID: &upd.ID}
		if cur.Status == string(domain.RequestApproved) {
			g, err := s.cancelGrant(ctx, tx, q, o, p, kind, id)
			if err != nil {
				return accepted{}, err
			}
			acc.GrantID = g
		}
		_, err = audit.Emit(ctx, q, audit.Message{Topic: audit.TopicRequestDecided, Key: id.String(),
			Payload: map[string]any{"request_id": id, "status": upd.Status}})
		return acc, err
	})
}

// cancelGrant cascades a request cancel to its grant, if any.
func (s *server) cancelGrant(ctx context.Context, tx pgx.Tx, q *db.Queries, o op, p session.Principal, kind domain.ActorKind, requestID uuid.UUID) (*uuid.UUID, error) {
	g, err := q.GetGrantByRequest(ctx, requestID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if g, err = q.GetGrantForUpdate(ctx, g.ID); err != nil {
		return nil, err
	}
	reason := domain.ReasonRequesterCancelled
	ev, revoke := domain.EventCancel, false
	switch domain.GrantState(g.State) {
	case domain.GrantPlanned, domain.GrantPreflight, domain.GrantBlocked:
	case domain.GrantInvited, domain.GrantVerifying:
		ev, revoke = domain.EventRollback, true
	default:
		return nil, errf(http.StatusConflict, domain.ErrCodeConcurrentStateChanged, "grant is %s; surrender it instead", g.State)
	}
	upd, err := postgres.TransitionGrant(ctx, q, g.ID, g.Version, ev, kind, postgres.GrantPatch{Reason: &reason})
	if err != nil {
		return nil, err
	}
	e := s.event(o, p, kind, "grant", g.ID, "grant."+string(ev))
	e.Before, e.After = viewGrant(g), viewGrant(upd)
	if _, err := audit.Append(ctx, q, e); err != nil {
		return nil, err
	}
	if err := emitGrant(ctx, q, upd); err != nil {
		return nil, err
	}
	if revoke {
		if _, err := s.d.Jobs.InsertTx(ctx, tx, jobs.RevokeArgs{GrantID: g.ID, Op: jobs.RevokeRollback}, nil); err != nil {
			return nil, err
		}
	}
	return &g.ID, nil
}
