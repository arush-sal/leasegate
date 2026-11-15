package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Phase 3 EKS endpoints (spec 9.3, ADR-0018): registered clusters and their
// allowlists, and the hard checks on an EKS association request. The API
// never calls EKS; everything comes from the registry and discovery rows.

// codeScopeConflict: a request needs a different scope on a policy ARN that
// is already (or may soon be) associated with another scope (spec 4.5, T-10).
const codeScopeConflict domain.ErrorCode = "SCOPE_CONFLICT"

// EKS review warning codes (api/openapi.yaml EKSWarning).
const (
	warnNamespaceUnverified   = "NAMESPACE_UNVERIFIED"
	warnPreexistingEntry      = "PREEXISTING_ENTRY"
	warnExistingAssociation   = "EXISTING_ASSOCIATION"
	warnAccessModeUnsupported = "ACCESS_MODE_UNSUPPORTED"
)

func isEKS(provider string) bool { return provider == string(domain.ProviderEKS) }

type eksWarning struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// eksReview is what an approver sees for an EKS request (EKSReview).
type eksReview struct {
	ClusterKey         string       `json:"cluster_key"`
	PrincipalARN       string       `json:"principal_arn"`
	PolicyARN          string       `json:"policy_arn"`
	Scope              eks.Scope    `json:"scope"`
	EntryPresent       bool         `json:"entry_present"`
	EntryBrokerCreated bool         `json:"entry_broker_created"`
	EntryType          string       `json:"entry_type,omitempty"`
	Warnings           []eksWarning `json:"warnings"`
}

// eksFacts is an EKS request's parsed key and scope plus the discovery
// evidence the review and the hard checks are built from.
type eksFacts struct {
	edge       eks.Edge
	scope      eks.Scope
	mode       string     // cluster authentication mode; "" until discovered
	assocScope *eks.Scope // the observed association's scope, if one is discovered
	review     eksReview
}

// eksFactsFor parses edgeKey and ent and reads current discovery evidence.
// Only a malformed key or scope is an error (400).
func eksFactsFor(ctx context.Context, q *db.Queries, edgeKey string, ent domain.Entitlement) (eksFacts, error) {
	edge, err := eks.ParseEdgeKey(edgeKey)
	if err != nil {
		return eksFacts{}, badf("edge_key is not an EKS access policy association for an IAM user")
	}
	scope, err := eks.ScopeOf(ent)
	if err != nil {
		return eksFacts{}, badf("entitlement: %v", err)
	}
	f := eksFacts{edge: edge, scope: scope, review: eksReview{ClusterKey: edge.ClusterKey(), PrincipalARN: edge.PrincipalARN,
		PolicyARN: edge.PolicyARN, Scope: scope, Warnings: []eksWarning{}}}
	warn := func(code, detail string) { f.review.Warnings = append(f.review.Warnings, eksWarning{code, detail}) }

	cluster, _, meta, err := resourceByKey(ctx, q, edge.ClusterKey())
	if err != nil {
		return eksFacts{}, err
	}
	if cluster != nil {
		f.mode = meta[eks.MetaAuthMode]
	}
	if !eks.AccessEntriesSupported(f.mode) {
		warn(warnAccessModeUnsupported, "the cluster is not discovered with access mode API or API_AND_CONFIG_MAP")
	}
	entry, _, meta, err := resourceByKey(ctx, q, edge.EntryKey())
	if err != nil {
		return eksFacts{}, err
	}
	if entry != nil {
		f.review.EntryPresent, f.review.EntryType = true, meta[eks.MetaEntryType]
		f.review.EntryBrokerCreated = meta[eks.MetaBrokerCreated] == "true"
		if !f.review.EntryBrokerCreated {
			warn(warnPreexistingEntry, "the principal already has an access entry; it is preserved and never deleted")
		}
	}
	assoc, _, meta, err := resourceByKey(ctx, q, edge.Key())
	if err != nil {
		return eksFacts{}, err
	}
	if assoc != nil {
		var ns []string
		if raw := meta[eks.MetaNamespaces]; raw != "" {
			_ = json.Unmarshal([]byte(raw), &ns) // unreadable: the scope below is invalid and conflicts
		}
		s, err := eks.NewScope(eks.ScopeType(meta[eks.MetaScopeType]), ns)
		if err != nil {
			s = eks.Scope{Type: "unknown"} // never Equal: an unreadable scope is a conflict
		}
		f.assocScope = &s
		warn(warnExistingAssociation, "this access policy is already associated with the entry; it is never claimed or removed")
	}
	if scope.Type == eks.ScopeNamespace {
		warn(warnNamespaceUnverified, "EKS does not verify that the namespaces exist; LeaseGate never creates namespaces")
	}
	return f, nil
}

// eksCheck runs the EKS hard checks for a request on edgeKey (EKS-001..003,
// ID-003) before policy; every refusal stores nothing: the cluster is
// registered and discovered in a mode with access entries, the policy ARN and
// scope are allowlisted, the principal is the beneficiary's active mapping
// with the discovered ARN and unique ID, a present entry is STANDARD, and no
// observed association or live request on the edge has another scope.
// ponytail: the live-request check is not serialized; two concurrent
// different-scope requests can both pass here, and the worker then blocks the
// second SCOPE_CONFLICT. Lock the edge key if that matters.
func (s *server) eksCheck(ctx context.Context, q *db.Queries, edgeKey string, ent domain.Entitlement, beneficiary uuid.UUID) (eksReview, error) {
	f, err := eksFactsFor(ctx, q, edgeKey, ent)
	if err != nil {
		return eksReview{}, err
	}
	sc, err := q.ApprovedScope(ctx, db.ApprovedScopeParams{Provider: string(domain.ProviderEKS), ScopeKey: f.edge.ClusterKey()})
	if errors.Is(err, pgx.ErrNoRows) {
		return eksReview{}, outOfScope("the EKS cluster is not registered")
	} else if err != nil {
		return eksReview{}, err
	}
	cfg, err := clusterConfig(sc)
	if err != nil {
		return eksReview{}, err
	}
	switch {
	case !eks.AccessEntriesSupported(f.mode):
		return eksReview{}, outOfScope("the cluster is not discovered with an access mode that supports access entries")
	case !cfg.Allows(f.edge.PolicyARN, f.scope):
		return eksReview{}, outOfScope("the access policy or scope is not allowlisted for this cluster")
	}
	m, err := q.ActiveMapping(ctx, db.ActiveMappingParams{IdentityID: beneficiary, Provider: string(domain.ProviderAWS)})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return eksReview{}, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "the beneficiary has no active AWS identity mapping")
	case err != nil:
		return eksReview{}, err
	case m.ProviderPrincipalName == nil || *m.ProviderPrincipalName != f.edge.PrincipalKey():
		return eksReview{}, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "the entry's IAM user is not the beneficiary's mapped principal")
	}
	user, ids, _, err := resourceByKey(ctx, q, f.edge.PrincipalKey())
	if err != nil {
		return eksReview{}, err
	}
	if user == nil || ids[eks.IDARN] != f.edge.PrincipalARN || ids[awsiam.IDUniqueID] != m.ProviderPrincipalID {
		return eksReview{}, errf(http.StatusForbidden, domain.ErrCodeNotAuthorized, "the mapped IAM user is no longer the discovered principal")
	}
	if f.review.EntryPresent && f.review.EntryType != eks.EntryTypeStandard {
		return eksReview{}, outOfScope("the principal's access entry is not STANDARD (node, Fargate or system entries are never changed)")
	}
	conflict := errf(http.StatusConflict, codeScopeConflict, "the access policy is already associated or requested with a different scope")
	if f.assocScope != nil && !f.assocScope.Equal(f.scope) {
		return eksReview{}, conflict
	}
	live, err := q.LiveEdgeEntitlements(ctx, db.LiveEdgeEntitlementsParams{Provider: string(domain.ProviderEKS), EdgeKey: edgeKey})
	if err != nil {
		return eksReview{}, err
	}
	for _, row := range live {
		var other domain.Entitlement
		if err := json.Unmarshal(row.Entitlement, &other); err != nil {
			return eksReview{}, err
		}
		if sc, err := eks.ScopeOf(other); err != nil || !sc.Equal(f.scope) {
			return eksReview{}, conflict
		}
	}
	return f.review, nil
}

// requestEKSReview is the review of a stored eks request from current evidence.
func requestEKSReview(ctx context.Context, q *db.Queries, req db.Request) (*eksReview, error) {
	var ent domain.Entitlement
	if err := json.Unmarshal(req.Entitlement, &ent); err != nil {
		return nil, err
	}
	f, err := eksFactsFor(ctx, q, req.EdgeKey, ent)
	if err != nil {
		return nil, err
	}
	return &f.review, nil
}

func clusterConfig(sc db.ApprovedProviderScope) (eks.ClusterConfig, error) {
	var c eks.ClusterConfig
	if len(sc.EksConfig) == 0 {
		return c, errors.New("api: eks scope without eks_config")
	}
	err := json.Unmarshal(sc.EksConfig, &c)
	c.AllowedPolicyARNs, c.AllowedNamespaces = nonNil(c.AllowedPolicyARNs), nonNil(c.AllowedNamespaces)
	return c, err
}

// registerEKSScope checks an eks registration body: the scope key is a
// cluster key in a registered AWS account and the allowlist is valid.
func registerEKSScope(ctx context.Context, q *db.Queries, scopeKey string, cfg *eks.ClusterConfig) ([]byte, error) {
	acct, _, _, err := eks.ParseClusterKey(scopeKey)
	switch {
	case err != nil:
		return nil, badf("scope_key must be an EKS cluster key aws/<account>/eks/<region>/<cluster>")
	case cfg == nil:
		return nil, badf("eks allowlist required for provider eks")
	}
	if err := cfg.Validate(); err != nil {
		return nil, badf("eks: %v", err)
	}
	if _, err := q.ApprovedScope(ctx, db.ApprovedScopeParams{Provider: string(domain.ProviderAWS), ScopeKey: acct}); errors.Is(err, pgx.ErrNoRows) {
		return nil, outOfScope("the cluster's AWS account is not an approved scope")
	} else if err != nil {
		return nil, err
	}
	return json.Marshal(cfg)
}

type eksClusterView struct {
	ScopeID                uuid.UUID         `json:"scope_id"`
	ClusterKey             string            `json:"cluster_key"`
	Account                string            `json:"account"`
	Region                 string            `json:"region"`
	Name                   string            `json:"name"`
	AuthenticationMode     *string           `json:"authentication_mode"`
	AccessEntriesSupported bool              `json:"access_entries_supported"`
	Allowlist              eks.ClusterConfig `json:"allowlist"`
	RequestEntryKey        *string           `json:"request_entry_key"`
}

// listEKSClusters lists approved clusters with their allowlist, discovered
// access mode and the beneficiary's access entry key (from the active aws
// mapping's discovered user ARN; null without one).
func (s *server) listEKSClusters(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	ctx := r.Context()
	q := db.New(s.d.Store.Pool)
	ben, err := readBeneficiary(r, p)
	if err != nil {
		return err
	}
	userKey, err := awsPrincipal(ctx, q, ben)
	if err != nil {
		return err
	}
	userARN := ""
	if userKey != "" {
		_, ids, _, err := resourceByKey(ctx, q, userKey)
		if err != nil {
			return err
		}
		userARN = ids[eks.IDARN]
	}
	rows, err := q.ApprovedEKSScopes(ctx)
	if err != nil {
		return err
	}
	items := make([]eksClusterView, 0, len(rows))
	for _, sc := range rows {
		acct, region, name, err := eks.ParseClusterKey(sc.ScopeKey)
		if err != nil {
			continue // not requestable; registration never stores one
		}
		cfg, err := clusterConfig(sc)
		if err != nil {
			return err
		}
		v := eksClusterView{ScopeID: sc.ID, ClusterKey: sc.ScopeKey, Account: acct, Region: region, Name: name, Allowlist: cfg}
		res, _, meta, err := resourceByKey(ctx, q, sc.ScopeKey)
		if err != nil {
			return err
		}
		if mode := meta[eks.MetaAuthMode]; res != nil && mode != "" {
			v.AuthenticationMode, v.AccessEntriesSupported = &mode, eks.AccessEntriesSupported(mode)
		}
		entry := eks.Edge{Account: acct, Region: region, Cluster: name, PrincipalARN: userARN}.EntryKey()
		if e, err := eks.ParseEntryKey(entry); err == nil && e.PrincipalKey() == userKey {
			v.RequestEntryKey = &entry
		}
		items = append(items, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// updateEKSAllowlist replaces a registered cluster's allowlist
// (configuration policy, audited with before and after). It never touches
// EKS; requests are re-checked against it at creation and approval, and the
// worker re-checks before any write.
func (s *server) updateEKSAllowlist(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var b struct {
		EKS    *eks.ClusterConfig `json:"eks"`
		Reason string             `json:"reason"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	switch {
	case b.EKS == nil:
		return badf("eks allowlist required")
	case blank(b.Reason) || len(b.Reason) > 2000:
		return badf("reason required (at most 2000 characters)")
	}
	if err := b.EKS.Validate(); err != nil {
		return badf("eks: %v", err)
	}
	cfg, err := json.Marshal(b.EKS)
	if err != nil {
		return err
	}
	ctx := r.Context()
	o := newOp(r, p, "scope.eks_allowlist", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	sc, err := db.New(s.d.Store.Pool).GetScope(ctx, id)
	switch {
	case err != nil:
		return found(err)
	case !isEKS(sc.Provider):
		return badf("only an eks cluster scope has an allowlist")
	}
	c := policy.Configuration{Action: policy.ActionEKSAllowlist, Provider: sc.Provider, TargetKey: sc.ScopeKey, Setting: "allowlist", Reason: b.Reason}
	return s.configure(ctx, w, o, p, c, func(ctx context.Context, q *db.Queries) (accepted, audit.Event, error) {
		cur, err := q.ScopeForUpdate(ctx, id)
		if err != nil {
			return accepted{}, audit.Event{}, err
		}
		upd, err := q.SetEKSConfig(ctx, db.SetEKSConfigParams{ID: id, EksConfig: cfg})
		if errors.Is(err, pgx.ErrNoRows) {
			return accepted{}, audit.Event{}, conflictf("the cluster scope is not approved")
		} else if err != nil {
			return accepted{}, audit.Event{}, err
		}
		e := audit.Event{EntityType: "scope", EntityID: id, Action: "scope.eks_allowlist_updated", Before: viewScope(cur), After: viewScope(upd)}
		return accepted{Status: upd.Status, EntityID: &id}, e, nil
	})
}
