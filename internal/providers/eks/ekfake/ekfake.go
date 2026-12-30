// Package ekfake is an in-memory fake of the EKS access entry API slice the
// eks adapter uses (eks.API). It never talks to AWS. It models the semantics
// the adapter's safety depends on: one access entry per principal,
// AssociateAccessPolicy as an upsert (an existing association keeps its
// associatedAt and gets a new modifiedAt and the new scope), CreateAccessEntry
// idempotent per ClientRequestToken, node/Fargate entry types, tags,
// injectable errors and eventual consistency (stale reads after a write).
package ekfake

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/eks/types"
)

// Assoc is one access policy association.
type Assoc struct {
	Scope                    types.AccessScope
	AssociatedAt, ModifiedAt time.Time
}

// Entry is one access entry.
type Entry struct {
	Type, Username string
	Groups         []string
	Tags           map[string]string
	Token          string // ClientRequestToken it was created with
	CreatedAt      time.Time
	Assoc          map[string]*Assoc // by policy ARN
}

// Cluster is one cluster.
type Cluster struct {
	Name, ARN, Mode, Status string
	Tags                    map[string]string
	Entries                 map[string]*Entry // by principal ARN
}

// State is the whole fake account/region.
type State struct{ Clusters map[string]*Cluster }

// Fake implements eks.API.
type Fake struct {
	mu      sync.Mutex
	s       State
	stale   *State // served to reads while lag > 0
	lag     int
	Lag     int // reads served stale after each write
	account string
	region  string
	calls   map[string]int
	fail    map[string][]error
	now     func() time.Time
}

// New returns an empty fake for account/region.
func New(account, region string) *Fake {
	return &Fake{s: State{Clusters: map[string]*Cluster{}}, account: account, region: region, calls: map[string]int{},
		fail: map[string][]error{}, now: time.Now}
}

// AddCluster adds a cluster with authentication mode mode.
func (f *Fake) AddCluster(name, mode string, tags map[string]string) *Cluster {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &Cluster{Name: name, ARN: "arn:aws:eks:" + f.region + ":" + f.account + ":cluster/" + name, Mode: mode, Status: "ACTIVE",
		Tags: tags, Entries: map[string]*Entry{}}
	f.s.Clusters[name] = c
	return c
}

// AddEntry adds an access entry (any type) created out of band.
func (f *Fake) AddEntry(cluster, principal, typ string, tags map[string]string) *Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := &Entry{Type: typ, Tags: tags, CreatedAt: f.now(), Assoc: map[string]*Assoc{}}
	f.s.Clusters[cluster].Entries[principal] = e
	return e
}

// Associate adds an association out of band.
func (f *Fake) Associate(cluster, principal, policy string, scope types.AccessScope) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	f.s.Clusters[cluster].Entries[principal].Assoc[policy] = &Assoc{Scope: scope, AssociatedAt: now, ModifiedAt: now}
}

// Mutate edits the live state directly (out-of-band changes); no stale window.
func (f *Fake) Mutate(fn func(*State)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.s)
}

// FailNext makes the next calls of op return errs in order.
func (f *Fake) FailNext(op string, errs ...error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[op] = append(f.fail[op], errs...)
}

// Calls is how often op was called.
func (f *Fake) Calls(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[op]
}

// Writes is the number of mutating calls (including failed ones).
func (f *Fake) Writes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, op := range []string{"CreateAccessEntry", "DeleteAccessEntry", "AssociateAccessPolicy", "DisassociateAccessPolicy"} {
		n += f.calls[op]
	}
	return n
}

// Entry returns a copy of the live entry (nil if absent).
func (f *Fake) Entry(cluster, principal string) *Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.s.Clusters[cluster].Entries[principal]
	if e == nil {
		return nil
	}
	c := cloneEntry(e)
	return c
}

func cloneEntry(e *Entry) *Entry {
	c := *e
	c.Tags, c.Groups = maps.Clone(e.Tags), slices.Clone(e.Groups)
	c.Assoc = map[string]*Assoc{}
	for k, a := range e.Assoc {
		ac := *a
		ac.Scope.Namespaces = slices.Clone(a.Scope.Namespaces)
		c.Assoc[k] = &ac
	}
	return &c
}

func (s *State) clone() *State {
	c := &State{Clusters: map[string]*Cluster{}}
	for n, cl := range s.Clusters {
		cc := *cl
		cc.Tags = maps.Clone(cl.Tags)
		cc.Entries = map[string]*Entry{}
		for p, e := range cl.Entries {
			cc.Entries[p] = cloneEntry(e)
		}
		c.Clusters[n] = &cc
	}
	return c
}

// begin counts the call and returns an injected error, if any.
func (f *Fake) begin(op string) error {
	f.calls[op]++
	if errs := f.fail[op]; len(errs) > 0 {
		f.fail[op] = errs[1:]
		return errs[0]
	}
	return nil
}

// read is the state a read sees (stale during the lag window).
func (f *Fake) read() *State {
	if f.lag > 0 && f.stale != nil {
		f.lag--
		return f.stale
	}
	return &f.s
}

// write opens a stale window holding the pre-write state.
func (f *Fake) write() {
	if f.Lag > 0 {
		f.stale, f.lag = f.s.clone(), f.Lag
	}
}

func notFound(msg string) error { return &types.ResourceNotFoundException{Message: aws.String(msg)} }

func (s *State) cluster(name *string) (*Cluster, error) {
	c := s.Clusters[aws.ToString(name)]
	if c == nil {
		return nil, notFound("no cluster " + aws.ToString(name))
	}
	return c, nil
}

func (s *State) entry(cluster, principal *string) (*Entry, error) {
	c, err := s.cluster(cluster)
	if err != nil {
		return nil, err
	}
	if c.Mode == "CONFIG_MAP" {
		return nil, &types.InvalidRequestException{Message: aws.String("cluster authentication mode does not support access entries")}
	}
	e := c.Entries[aws.ToString(principal)]
	if e == nil {
		return nil, notFound("no access entry " + aws.ToString(principal))
	}
	return e, nil
}

func (f *Fake) entryOut(cluster, principal string, e *Entry) *types.AccessEntry {
	return &types.AccessEntry{AccessEntryArn: aws.String("arn:aws:eks:" + f.region + ":" + f.account + ":access-entry/" + cluster + "/x"),
		ClusterName: aws.String(cluster), CreatedAt: aws.Time(e.CreatedAt), ModifiedAt: aws.Time(e.CreatedAt),
		KubernetesGroups: slices.Clone(e.Groups), PrincipalArn: aws.String(principal), Tags: maps.Clone(e.Tags),
		Type: aws.String(e.Type), Username: aws.String(e.Username)}
}

// DescribeCluster implements eks.API.
func (f *Fake) DescribeCluster(_ context.Context, in *eks.DescribeClusterInput, _ ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("DescribeCluster"); err != nil {
		return nil, err
	}
	c, err := f.s.cluster(in.Name)
	if err != nil {
		return nil, err
	}
	return &eks.DescribeClusterOutput{Cluster: &types.Cluster{Name: aws.String(c.Name), Arn: aws.String(c.ARN),
		Status: types.ClusterStatus(c.Status), Tags: maps.Clone(c.Tags),
		AccessConfig: &types.AccessConfigResponse{AuthenticationMode: types.AuthenticationMode(c.Mode)}}}, nil
}

// ListAccessEntries implements eks.API (MaxResults, NextToken).
func (f *Fake) ListAccessEntries(_ context.Context, in *eks.ListAccessEntriesInput, _ ...func(*eks.Options)) (*eks.ListAccessEntriesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("ListAccessEntries"); err != nil {
		return nil, err
	}
	c, err := f.read().cluster(in.ClusterName)
	if err != nil {
		return nil, err
	}
	if c.Mode == "CONFIG_MAP" {
		return nil, &types.InvalidRequestException{Message: aws.String("cluster authentication mode does not support access entries")}
	}
	ps := slices.Collect(maps.Keys(c.Entries))
	sort.Strings(ps)
	from := 0
	if in.NextToken != nil {
		if from, err = strconv.Atoi(*in.NextToken); err != nil || from < 0 {
			return nil, &types.InvalidParameterException{Message: aws.String("invalid nextToken")}
		}
	}
	from = min(from, len(ps))
	to := len(ps)
	if m := int(aws.ToInt32(in.MaxResults)); m > 0 {
		to = min(to, from+m)
	}
	out := &eks.ListAccessEntriesOutput{AccessEntries: ps[from:to]}
	if to < len(ps) {
		out.NextToken = aws.String(strconv.Itoa(to))
	}
	return out, nil
}

// DescribeAccessEntry implements eks.API.
func (f *Fake) DescribeAccessEntry(_ context.Context, in *eks.DescribeAccessEntryInput, _ ...func(*eks.Options)) (*eks.DescribeAccessEntryOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("DescribeAccessEntry"); err != nil {
		return nil, err
	}
	e, err := f.read().entry(in.ClusterName, in.PrincipalArn)
	if err != nil {
		return nil, err
	}
	return &eks.DescribeAccessEntryOutput{AccessEntry: f.entryOut(aws.ToString(in.ClusterName), aws.ToString(in.PrincipalArn), e)}, nil
}

// ListAssociatedAccessPolicies implements eks.API (one page).
func (f *Fake) ListAssociatedAccessPolicies(_ context.Context, in *eks.ListAssociatedAccessPoliciesInput,
	_ ...func(*eks.Options)) (*eks.ListAssociatedAccessPoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("ListAssociatedAccessPolicies"); err != nil {
		return nil, err
	}
	e, err := f.read().entry(in.ClusterName, in.PrincipalArn)
	if err != nil {
		return nil, err
	}
	out := &eks.ListAssociatedAccessPoliciesOutput{ClusterName: in.ClusterName, PrincipalArn: in.PrincipalArn}
	for _, arn := range slices.Sorted(maps.Keys(e.Assoc)) {
		a := e.Assoc[arn]
		out.AssociatedAccessPolicies = append(out.AssociatedAccessPolicies, types.AssociatedAccessPolicy{PolicyArn: aws.String(arn),
			AccessScope:  &types.AccessScope{Type: a.Scope.Type, Namespaces: slices.Clone(a.Scope.Namespaces)},
			AssociatedAt: aws.Time(a.AssociatedAt), ModifiedAt: aws.Time(a.ModifiedAt)})
	}
	return out, nil
}

// CreateAccessEntry implements eks.API: a principal with an entry is
// ResourceInUse unless the same ClientRequestToken created it (idempotent retry).
func (f *Fake) CreateAccessEntry(_ context.Context, in *eks.CreateAccessEntryInput, _ ...func(*eks.Options)) (*eks.CreateAccessEntryOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("CreateAccessEntry"); err != nil {
		return nil, err
	}
	c, err := f.s.cluster(in.ClusterName)
	if err != nil {
		return nil, err
	}
	p := aws.ToString(in.PrincipalArn)
	if e := c.Entries[p]; e != nil {
		if in.ClientRequestToken != nil && e.Token == *in.ClientRequestToken {
			return &eks.CreateAccessEntryOutput{AccessEntry: f.entryOut(c.Name, p, e)}, nil
		}
		return nil, &types.ResourceInUseException{Message: aws.String("access entry exists")}
	}
	f.write()
	typ := aws.ToString(in.Type)
	if typ == "" {
		typ = "STANDARD"
	}
	e := &Entry{Type: typ, Username: aws.ToString(in.Username), Groups: slices.Clone(in.KubernetesGroups), Tags: maps.Clone(in.Tags),
		Token: aws.ToString(in.ClientRequestToken), CreatedAt: f.now(), Assoc: map[string]*Assoc{}}
	c.Entries[p] = e
	return &eks.CreateAccessEntryOutput{AccessEntry: f.entryOut(c.Name, p, e)}, nil
}

// DeleteAccessEntry implements eks.API (its associations go with it).
func (f *Fake) DeleteAccessEntry(_ context.Context, in *eks.DeleteAccessEntryInput, _ ...func(*eks.Options)) (*eks.DeleteAccessEntryOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("DeleteAccessEntry"); err != nil {
		return nil, err
	}
	if _, err := f.s.entry(in.ClusterName, in.PrincipalArn); err != nil {
		return nil, err
	}
	f.write()
	delete(f.s.Clusters[aws.ToString(in.ClusterName)].Entries, aws.ToString(in.PrincipalArn))
	return &eks.DeleteAccessEntryOutput{}, nil
}

// AssociateAccessPolicy implements eks.API as an upsert: an existing
// association is overwritten in place (scope replaced, associatedAt kept).
func (f *Fake) AssociateAccessPolicy(_ context.Context, in *eks.AssociateAccessPolicyInput,
	_ ...func(*eks.Options)) (*eks.AssociateAccessPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("AssociateAccessPolicy"); err != nil {
		return nil, err
	}
	e, err := f.s.entry(in.ClusterName, in.PrincipalArn)
	if err != nil {
		return nil, err
	}
	f.write()
	now := f.now()
	arn := aws.ToString(in.PolicyArn)
	a := e.Assoc[arn]
	if a == nil {
		a = &Assoc{AssociatedAt: now}
		e.Assoc[arn] = a
	}
	a.ModifiedAt = now
	if in.AccessScope != nil {
		a.Scope = types.AccessScope{Type: in.AccessScope.Type, Namespaces: slices.Clone(in.AccessScope.Namespaces)}
	}
	return &eks.AssociateAccessPolicyOutput{ClusterName: in.ClusterName, PrincipalArn: in.PrincipalArn,
		AssociatedAccessPolicy: &types.AssociatedAccessPolicy{PolicyArn: in.PolicyArn, AccessScope: in.AccessScope,
			AssociatedAt: aws.Time(a.AssociatedAt), ModifiedAt: aws.Time(a.ModifiedAt)}}, nil
}

// DisassociateAccessPolicy implements eks.API.
func (f *Fake) DisassociateAccessPolicy(_ context.Context, in *eks.DisassociateAccessPolicyInput,
	_ ...func(*eks.Options)) (*eks.DisassociateAccessPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("DisassociateAccessPolicy"); err != nil {
		return nil, err
	}
	e, err := f.s.entry(in.ClusterName, in.PrincipalArn)
	if err != nil {
		return nil, err
	}
	if e.Assoc[aws.ToString(in.PolicyArn)] == nil {
		return nil, notFound("no association")
	}
	f.write()
	delete(e.Assoc, aws.ToString(in.PolicyArn))
	return &eks.DisassociateAccessPolicyOutput{}, nil
}
