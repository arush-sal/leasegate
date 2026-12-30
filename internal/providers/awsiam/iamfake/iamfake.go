// Package iamfake is an in-memory IAM implementing awsiam.API for tests. It
// never talks to AWS. Documents are returned URL-encoded like the real API;
// errors are the SDK's typed exceptions. Test hooks: Fail (next call of a
// method), Lag (attachment readback shows the state before the last write),
// Calls.
package iamfake

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// User is one IAM user.
type User struct {
	Name, ID, Path, Boundary string
	Tags                     map[string]string
	Inline                   map[string]string
	Attached                 []string // policy ARNs
}

// Group is one IAM group.
type Group struct {
	Name, ID, Path string
	Members        []string // user names
	Inline         map[string]string
	Attached       []string
}

// Role is one IAM role.
type Role struct {
	Name, ID, Path, Trust, Boundary string
	MaxSession                      int32
	Tags                            map[string]string
	Inline                          map[string]string
	Attached                        []string
}

// Policy is one managed policy; Versions[len-1] is the default.
type Policy struct {
	ARN, Name, ID, Path string
	Tags                map[string]string
	Versions            []string
	AWSManaged          bool
}

// State is the account content (Mutate hands it to tests).
type State struct {
	Users    map[string]*User
	Groups   map[string]*Group
	Roles    map[string]*Role
	Policies map[string]*Policy // by ARN
}

// Fake is the in-memory IAM. Safe for concurrent use.
type Fake struct {
	Account string

	mu     sync.Mutex
	s      State
	calls  map[string]int
	fail   map[string]error
	lag    int
	before map[string][]string // user name -> attachments+groups snapshot before the last write
	seq    int
	sim    func(action, resource string) string
}

// New returns an empty account.
func New(account string) *Fake {
	return &Fake{Account: account, s: State{Users: map[string]*User{}, Groups: map[string]*Group{}, Roles: map[string]*Role{},
		Policies: map[string]*Policy{}}, calls: map[string]int{}, fail: map[string]error{}, before: map[string][]string{}}
}

func (f *Fake) id(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s%016d", prefix, f.seq)
}

// AddUser adds a user (path "/").
func (f *Fake) AddUser(name string, tags map[string]string) *User {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := &User{Name: name, ID: f.id("AIDA"), Path: "/", Tags: tags, Inline: map[string]string{}}
	f.s.Users[name] = u
	return u
}

// DeleteUser removes a user (its attachments and memberships go with it).
func (f *Fake) DeleteUser(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.s.Users, name)
	for _, g := range f.s.Groups {
		g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == name })
	}
}

// AddGroup adds a group.
func (f *Fake) AddGroup(name string) *Group {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := &Group{Name: name, ID: f.id("AGPA"), Path: "/", Inline: map[string]string{}}
	f.s.Groups[name] = g
	return g
}

// AddRole adds a role with trust document trust.
func (f *Fake) AddRole(name, path, trust string, maxSession int32) *Role {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := &Role{Name: name, ID: f.id("AROA"), Path: path, Trust: trust, MaxSession: maxSession, Inline: map[string]string{}}
	f.s.Roles[name] = r
	return r
}

// AddPolicy adds a customer managed policy (awsManaged: an AWS managed one).
func (f *Fake) AddPolicy(name, doc string, awsManaged bool) *Policy {
	f.mu.Lock()
	defer f.mu.Unlock()
	owner := f.Account
	if awsManaged {
		owner = "aws"
	}
	p := &Policy{ARN: "arn:aws:iam::" + owner + ":policy/" + name, Name: name, ID: f.id("ANPA"), Path: "/", Versions: []string{doc},
		AWSManaged: awsManaged}
	f.s.Policies[p.ARN] = p
	return p
}

// AddPolicyVersion makes doc the new default version of arn (out of band).
func (f *Fake) AddPolicyVersion(arn, doc string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.s.Policies[arn].Versions = append(f.s.Policies[arn].Versions, doc)
}

// Policy returns a copy of the policy at arn (nil if absent).
func (f *Fake) Policy(arn string) *Policy {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.s.Policies[arn]
	if p == nil {
		return nil
	}
	c := *p
	return &c
}

// Mutate runs fn on the account under the lock (out-of-band changes in tests).
func (f *Fake) Mutate(fn func(s *State)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.s)
}

// Fail makes the next call of method fail with err.
func (f *Fake) Fail(method string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[method] = err
}

// Lag makes the next n attachment/membership reads show the state before the
// last write (IAM eventual consistency, T-26).
func (f *Fake) Lag(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lag = n
}

// Simulate sets the simulator's decision function (default: allowed).
func (f *Fake) Simulate(fn func(action, resource string) string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sim = fn
}

// Calls returns how many times method ran.
func (f *Fake) Calls(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[method]
}

// Writes returns the total number of mutating calls.
func (f *Fake) Writes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, m := range []string{"AttachUserPolicy", "DetachUserPolicy", "AddUserToGroup", "RemoveUserFromGroup", "CreatePolicy",
		"DeletePolicy", "DeletePolicyVersion"} {
		n += f.calls[m]
	}
	return n
}

// call counts method and returns an injected failure.
func (f *Fake) call(method string) error {
	f.calls[method]++
	if err := f.fail[method]; err != nil {
		delete(f.fail, method)
		return err
	}
	return nil
}

func noSuch(what string) error {
	return &types.NoSuchEntityException{Message: aws.String(what + " not found")}
}

func enc(doc string) *string {
	return aws.String(strings.ReplaceAll(url.QueryEscape(doc), "+", "%20"))
}

func tagsOf(m map[string]string) []types.Tag {
	var out []types.Tag
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, types.Tag{Key: aws.String(k), Value: aws.String(m[k])})
	}
	return out
}

func (f *Fake) arn(kind, path, name string) *string {
	return aws.String("arn:aws:iam::" + f.Account + ":" + kind + path + name)
}

func (f *Fake) user(name *string) (*User, error) {
	u := f.s.Users[aws.ToString(name)]
	if u == nil {
		return nil, noSuch("user " + aws.ToString(name))
	}
	return u, nil
}

func (f *Fake) userType(u *User) types.User {
	t := types.User{UserName: aws.String(u.Name), UserId: aws.String(u.ID), Path: aws.String(u.Path), Arn: f.arn("user", u.Path, u.Name),
		Tags: tagsOf(u.Tags)}
	if u.Boundary != "" {
		t.PermissionsBoundary = &types.AttachedPermissionsBoundary{PermissionsBoundaryArn: aws.String(u.Boundary)}
	}
	return t
}

func (f *Fake) groupType(g *Group) types.Group {
	return types.Group{GroupName: aws.String(g.Name), GroupId: aws.String(g.ID), Path: aws.String(g.Path), Arn: f.arn("group", g.Path, g.Name)}
}

func (f *Fake) roleType(r *Role) types.Role {
	t := types.Role{RoleName: aws.String(r.Name), RoleId: aws.String(r.ID), Path: aws.String(r.Path), Arn: f.arn("role", r.Path, r.Name),
		AssumeRolePolicyDocument: enc(r.Trust), MaxSessionDuration: aws.Int32(r.MaxSession), Tags: tagsOf(r.Tags)}
	if r.Boundary != "" {
		t.PermissionsBoundary = &types.AttachedPermissionsBoundary{PermissionsBoundaryArn: aws.String(r.Boundary)}
	}
	return t
}

func (f *Fake) attachments(arn string) (n int32) {
	for _, u := range f.s.Users {
		if slices.Contains(u.Attached, arn) {
			n++
		}
	}
	for _, g := range f.s.Groups {
		if slices.Contains(g.Attached, arn) {
			n++
		}
	}
	for _, r := range f.s.Roles {
		if slices.Contains(r.Attached, arn) {
			n++
		}
	}
	return n
}

func (f *Fake) policyType(p *Policy) types.Policy {
	return types.Policy{Arn: aws.String(p.ARN), PolicyName: aws.String(p.Name), PolicyId: aws.String(p.ID), Path: aws.String(p.Path),
		DefaultVersionId: aws.String(fmt.Sprintf("v%d", len(p.Versions))), AttachmentCount: aws.Int32(f.attachments(p.ARN)),
		IsAttachable: true, Tags: tagsOf(p.Tags)}
}

func attached(arns []string) []types.AttachedPolicy {
	out := []types.AttachedPolicy{}
	for _, a := range arns {
		out = append(out, types.AttachedPolicy{PolicyArn: aws.String(a), PolicyName: aws.String(a[strings.LastIndex(a, "/")+1:])})
	}
	return out
}

// snapshot records u's readable edges before a write (for Lag).
func (f *Fake) snapshot(u *User) {
	var groups []string
	for _, g := range f.s.Groups {
		if slices.Contains(g.Members, u.Name) {
			groups = append(groups, "group:"+g.Name)
		}
	}
	f.before[u.Name] = append(slices.Clone(u.Attached), groups...)
}

// lagged returns the pre-write snapshot of u while a lag is pending.
func (f *Fake) lagged(u *User) ([]string, bool) {
	if f.lag <= 0 {
		return nil, false
	}
	s, ok := f.before[u.Name]
	if !ok {
		return nil, false
	}
	f.lag--
	return s, true
}

// GetUser implements awsiam.API.
func (f *Fake) GetUser(_ context.Context, in *iam.GetUserInput, _ ...func(*iam.Options)) (*iam.GetUserOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("GetUser"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	t := f.userType(u)
	return &iam.GetUserOutput{User: &t}, nil
}

// page returns the listing page at marker (an offset) of at most maxItems (nil: all) and the next page's
// marker, like IAM's Marker/MaxItems/IsTruncated.
func page[T any](items []T, marker *string, maxItems *int32) (out []T, truncated bool, next *string) {
	from, _ := strconv.Atoi(aws.ToString(marker))
	from = min(max(from, 0), len(items))
	to := len(items)
	if m := int(aws.ToInt32(maxItems)); m > 0 {
		to = min(to, from+m)
	}
	if to < len(items) {
		return items[from:to], true, aws.String(strconv.Itoa(to))
	}
	return items[from:to], false, nil
}

// ListUsers implements awsiam.API (Marker, MaxItems).
func (f *Fake) ListUsers(_ context.Context, in *iam.ListUsersInput, _ ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListUsers"); err != nil {
		return nil, err
	}
	var all []types.User
	for _, k := range slices.Sorted(maps.Keys(f.s.Users)) {
		t := f.userType(f.s.Users[k])
		t.Tags = nil // ListUsers does not return tags
		all = append(all, t)
	}
	out := &iam.ListUsersOutput{}
	out.Users, out.IsTruncated, out.Marker = page(all, in.Marker, in.MaxItems)
	return out, nil
}

// ListGroups implements awsiam.API (Marker, MaxItems).
func (f *Fake) ListGroups(_ context.Context, in *iam.ListGroupsInput, _ ...func(*iam.Options)) (*iam.ListGroupsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListGroups"); err != nil {
		return nil, err
	}
	var all []types.Group
	for _, k := range slices.Sorted(maps.Keys(f.s.Groups)) {
		all = append(all, f.groupType(f.s.Groups[k]))
	}
	out := &iam.ListGroupsOutput{}
	out.Groups, out.IsTruncated, out.Marker = page(all, in.Marker, in.MaxItems)
	return out, nil
}

// GetGroup implements awsiam.API.
func (f *Fake) GetGroup(_ context.Context, in *iam.GetGroupInput, _ ...func(*iam.Options)) (*iam.GetGroupOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("GetGroup"); err != nil {
		return nil, err
	}
	g := f.s.Groups[aws.ToString(in.GroupName)]
	if g == nil {
		return nil, noSuch("group")
	}
	t := f.groupType(g)
	out := &iam.GetGroupOutput{Group: &t}
	for _, m := range slices.Sorted(slices.Values(g.Members)) {
		if u := f.s.Users[m]; u != nil {
			out.Users = append(out.Users, f.userType(u))
		}
	}
	return out, nil
}

// ListGroupsForUser implements awsiam.API.
func (f *Fake) ListGroupsForUser(_ context.Context, in *iam.ListGroupsForUserInput, _ ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListGroupsForUser"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	out := &iam.ListGroupsForUserOutput{}
	if snap, ok := f.lagged(u); ok {
		for _, s := range snap {
			if name, ok := strings.CutPrefix(s, "group:"); ok && f.s.Groups[name] != nil {
				out.Groups = append(out.Groups, f.groupType(f.s.Groups[name]))
			}
		}
		return out, nil
	}
	for _, k := range slices.Sorted(maps.Keys(f.s.Groups)) {
		if slices.Contains(f.s.Groups[k].Members, u.Name) {
			out.Groups = append(out.Groups, f.groupType(f.s.Groups[k]))
		}
	}
	return out, nil
}

// ListRoles implements awsiam.API (Marker, MaxItems).
func (f *Fake) ListRoles(_ context.Context, in *iam.ListRolesInput, _ ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListRoles"); err != nil {
		return nil, err
	}
	var all []types.Role
	for _, k := range slices.Sorted(maps.Keys(f.s.Roles)) {
		t := f.roleType(f.s.Roles[k])
		t.Tags, t.PermissionsBoundary = nil, nil
		all = append(all, t)
	}
	out := &iam.ListRolesOutput{}
	out.Roles, out.IsTruncated, out.Marker = page(all, in.Marker, in.MaxItems)
	return out, nil
}

// GetRole implements awsiam.API.
func (f *Fake) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("GetRole"); err != nil {
		return nil, err
	}
	r := f.s.Roles[aws.ToString(in.RoleName)]
	if r == nil {
		return nil, noSuch("role")
	}
	t := f.roleType(r)
	return &iam.GetRoleOutput{Role: &t}, nil
}

// ListPolicies implements awsiam.API (Scope, PathPrefix, OnlyAttached, Marker, MaxItems).
func (f *Fake) ListPolicies(_ context.Context, in *iam.ListPoliciesInput, _ ...func(*iam.Options)) (*iam.ListPoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListPolicies"); err != nil {
		return nil, err
	}
	var all []types.Policy
	for _, k := range slices.Sorted(maps.Keys(f.s.Policies)) {
		p := f.s.Policies[k]
		switch {
		case in.Scope == types.PolicyScopeTypeLocal && p.AWSManaged, in.Scope == types.PolicyScopeTypeAws && !p.AWSManaged:
		case in.PathPrefix != nil && !strings.HasPrefix(p.Path, *in.PathPrefix):
		case in.OnlyAttached && f.attachments(p.ARN) == 0:
		default:
			t := f.policyType(p)
			t.Tags = nil
			all = append(all, t)
		}
	}
	out := &iam.ListPoliciesOutput{}
	out.Policies, out.IsTruncated, out.Marker = page(all, in.Marker, in.MaxItems)
	return out, nil
}

func (f *Fake) policy(arn *string) (*Policy, error) {
	p := f.s.Policies[aws.ToString(arn)]
	if p == nil {
		return nil, noSuch("policy " + aws.ToString(arn))
	}
	return p, nil
}

// GetPolicy implements awsiam.API.
func (f *Fake) GetPolicy(_ context.Context, in *iam.GetPolicyInput, _ ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("GetPolicy"); err != nil {
		return nil, err
	}
	p, err := f.policy(in.PolicyArn)
	if err != nil {
		return nil, err
	}
	t := f.policyType(p)
	return &iam.GetPolicyOutput{Policy: &t}, nil
}

// GetPolicyVersion implements awsiam.API.
func (f *Fake) GetPolicyVersion(_ context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("GetPolicyVersion"); err != nil {
		return nil, err
	}
	p, err := f.policy(in.PolicyArn)
	if err != nil {
		return nil, err
	}
	var n int
	if _, err := fmt.Sscanf(aws.ToString(in.VersionId), "v%d", &n); err != nil || n < 1 || n > len(p.Versions) || p.Versions[n-1] == "" {
		return nil, noSuch("policy version")
	}
	return &iam.GetPolicyVersionOutput{PolicyVersion: &types.PolicyVersion{Document: enc(p.Versions[n-1]), VersionId: in.VersionId,
		IsDefaultVersion: n == len(p.Versions)}}, nil
}

// ListPolicyVersions implements awsiam.API.
func (f *Fake) ListPolicyVersions(_ context.Context, in *iam.ListPolicyVersionsInput, _ ...func(*iam.Options)) (*iam.ListPolicyVersionsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListPolicyVersions"); err != nil {
		return nil, err
	}
	p, err := f.policy(in.PolicyArn)
	if err != nil {
		return nil, err
	}
	out := &iam.ListPolicyVersionsOutput{}
	for i, d := range p.Versions {
		if d != "" {
			out.Versions = append(out.Versions, types.PolicyVersion{VersionId: aws.String(fmt.Sprintf("v%d", i+1)), IsDefaultVersion: i == len(p.Versions)-1})
		}
	}
	return out, nil
}

// ListEntitiesForPolicy implements awsiam.API.
func (f *Fake) ListEntitiesForPolicy(_ context.Context, in *iam.ListEntitiesForPolicyInput, _ ...func(*iam.Options)) (*iam.ListEntitiesForPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListEntitiesForPolicy"); err != nil {
		return nil, err
	}
	p, err := f.policy(in.PolicyArn)
	if err != nil {
		return nil, err
	}
	out := &iam.ListEntitiesForPolicyOutput{}
	for _, k := range slices.Sorted(maps.Keys(f.s.Users)) {
		if u := f.s.Users[k]; slices.Contains(u.Attached, p.ARN) {
			out.PolicyUsers = append(out.PolicyUsers, types.PolicyUser{UserName: aws.String(u.Name), UserId: aws.String(u.ID)})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(f.s.Groups)) {
		if g := f.s.Groups[k]; slices.Contains(g.Attached, p.ARN) {
			out.PolicyGroups = append(out.PolicyGroups, types.PolicyGroup{GroupName: aws.String(g.Name), GroupId: aws.String(g.ID)})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(f.s.Roles)) {
		if r := f.s.Roles[k]; slices.Contains(r.Attached, p.ARN) {
			out.PolicyRoles = append(out.PolicyRoles, types.PolicyRole{RoleName: aws.String(r.Name), RoleId: aws.String(r.ID)})
		}
	}
	return out, nil
}

// ListAttachedUserPolicies implements awsiam.API.
func (f *Fake) ListAttachedUserPolicies(_ context.Context, in *iam.ListAttachedUserPoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListAttachedUserPolicies"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	arns := u.Attached
	if snap, ok := f.lagged(u); ok {
		arns = slices.DeleteFunc(slices.Clone(snap), func(s string) bool { return strings.HasPrefix(s, "group:") })
	}
	return &iam.ListAttachedUserPoliciesOutput{AttachedPolicies: attached(arns)}, nil
}

// ListAttachedGroupPolicies implements awsiam.API.
func (f *Fake) ListAttachedGroupPolicies(_ context.Context, in *iam.ListAttachedGroupPoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedGroupPoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListAttachedGroupPolicies"); err != nil {
		return nil, err
	}
	g := f.s.Groups[aws.ToString(in.GroupName)]
	if g == nil {
		return nil, noSuch("group")
	}
	return &iam.ListAttachedGroupPoliciesOutput{AttachedPolicies: attached(g.Attached)}, nil
}

// ListAttachedRolePolicies implements awsiam.API.
func (f *Fake) ListAttachedRolePolicies(_ context.Context, in *iam.ListAttachedRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListAttachedRolePolicies"); err != nil {
		return nil, err
	}
	r := f.s.Roles[aws.ToString(in.RoleName)]
	if r == nil {
		return nil, noSuch("role")
	}
	return &iam.ListAttachedRolePoliciesOutput{AttachedPolicies: attached(r.Attached)}, nil
}

func inlineNames(m map[string]string) []string { return slices.Sorted(maps.Keys(m)) }

func inline(m map[string]string, name *string) (*string, error) {
	d, ok := m[aws.ToString(name)]
	if !ok {
		return nil, noSuch("inline policy")
	}
	return enc(d), nil
}

// ListUserPolicies implements awsiam.API.
func (f *Fake) ListUserPolicies(_ context.Context, in *iam.ListUserPoliciesInput, _ ...func(*iam.Options)) (*iam.ListUserPoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListUserPolicies"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	return &iam.ListUserPoliciesOutput{PolicyNames: inlineNames(u.Inline)}, nil
}

// GetUserPolicy implements awsiam.API.
func (f *Fake) GetUserPolicy(_ context.Context, in *iam.GetUserPolicyInput, _ ...func(*iam.Options)) (*iam.GetUserPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("GetUserPolicy"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	d, err := inline(u.Inline, in.PolicyName)
	return &iam.GetUserPolicyOutput{PolicyDocument: d, PolicyName: in.PolicyName, UserName: in.UserName}, err
}

// ListGroupPolicies implements awsiam.API.
func (f *Fake) ListGroupPolicies(_ context.Context, in *iam.ListGroupPoliciesInput, _ ...func(*iam.Options)) (*iam.ListGroupPoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListGroupPolicies"); err != nil {
		return nil, err
	}
	g := f.s.Groups[aws.ToString(in.GroupName)]
	if g == nil {
		return nil, noSuch("group")
	}
	return &iam.ListGroupPoliciesOutput{PolicyNames: inlineNames(g.Inline)}, nil
}

// GetGroupPolicy implements awsiam.API.
func (f *Fake) GetGroupPolicy(_ context.Context, in *iam.GetGroupPolicyInput, _ ...func(*iam.Options)) (*iam.GetGroupPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("GetGroupPolicy"); err != nil {
		return nil, err
	}
	g := f.s.Groups[aws.ToString(in.GroupName)]
	if g == nil {
		return nil, noSuch("group")
	}
	d, err := inline(g.Inline, in.PolicyName)
	return &iam.GetGroupPolicyOutput{PolicyDocument: d, PolicyName: in.PolicyName, GroupName: in.GroupName}, err
}

// ListRolePolicies implements awsiam.API.
func (f *Fake) ListRolePolicies(_ context.Context, in *iam.ListRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ListRolePolicies"); err != nil {
		return nil, err
	}
	r := f.s.Roles[aws.ToString(in.RoleName)]
	if r == nil {
		return nil, noSuch("role")
	}
	return &iam.ListRolePoliciesOutput{PolicyNames: inlineNames(r.Inline)}, nil
}

// GetRolePolicy implements awsiam.API.
func (f *Fake) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("GetRolePolicy"); err != nil {
		return nil, err
	}
	r := f.s.Roles[aws.ToString(in.RoleName)]
	if r == nil {
		return nil, noSuch("role")
	}
	d, err := inline(r.Inline, in.PolicyName)
	return &iam.GetRolePolicyOutput{PolicyDocument: d, PolicyName: in.PolicyName, RoleName: in.RoleName}, err
}

// SimulateCustomPolicy implements awsiam.API.
func (f *Fake) SimulateCustomPolicy(_ context.Context, in *iam.SimulateCustomPolicyInput, _ ...func(*iam.Options)) (*iam.SimulateCustomPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("SimulateCustomPolicy"); err != nil {
		return nil, err
	}
	res := in.ResourceArns
	if len(res) == 0 {
		res = []string{"*"}
	}
	out := &iam.SimulateCustomPolicyOutput{}
	for _, a := range in.ActionNames {
		for _, r := range res {
			d := "allowed"
			if f.sim != nil {
				d = f.sim(a, r)
			}
			out.EvaluationResults = append(out.EvaluationResults, types.EvaluationResult{EvalActionName: aws.String(a),
				EvalResourceName: aws.String(r), EvalDecision: types.PolicyEvaluationDecisionType(d)})
		}
	}
	return out, nil
}

// AttachUserPolicy implements awsiam.API (idempotent like IAM).
func (f *Fake) AttachUserPolicy(_ context.Context, in *iam.AttachUserPolicyInput, _ ...func(*iam.Options)) (*iam.AttachUserPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("AttachUserPolicy"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	if _, err := f.policy(in.PolicyArn); err != nil {
		return nil, err
	}
	f.snapshot(u)
	if !slices.Contains(u.Attached, *in.PolicyArn) {
		u.Attached = append(u.Attached, *in.PolicyArn)
	}
	return &iam.AttachUserPolicyOutput{}, nil
}

// DetachUserPolicy implements awsiam.API.
func (f *Fake) DetachUserPolicy(_ context.Context, in *iam.DetachUserPolicyInput, _ ...func(*iam.Options)) (*iam.DetachUserPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("DetachUserPolicy"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(u.Attached, aws.ToString(in.PolicyArn)) {
		return nil, noSuch("attachment")
	}
	f.snapshot(u)
	u.Attached = slices.DeleteFunc(u.Attached, func(a string) bool { return a == *in.PolicyArn })
	return &iam.DetachUserPolicyOutput{}, nil
}

// AddUserToGroup implements awsiam.API.
func (f *Fake) AddUserToGroup(_ context.Context, in *iam.AddUserToGroupInput, _ ...func(*iam.Options)) (*iam.AddUserToGroupOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("AddUserToGroup"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	g := f.s.Groups[aws.ToString(in.GroupName)]
	if g == nil {
		return nil, noSuch("group")
	}
	f.snapshot(u)
	if !slices.Contains(g.Members, u.Name) {
		g.Members = append(g.Members, u.Name)
	}
	return &iam.AddUserToGroupOutput{}, nil
}

// RemoveUserFromGroup implements awsiam.API.
func (f *Fake) RemoveUserFromGroup(_ context.Context, in *iam.RemoveUserFromGroupInput, _ ...func(*iam.Options)) (*iam.RemoveUserFromGroupOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("RemoveUserFromGroup"); err != nil {
		return nil, err
	}
	u, err := f.user(in.UserName)
	if err != nil {
		return nil, err
	}
	g := f.s.Groups[aws.ToString(in.GroupName)]
	if g == nil || !slices.Contains(g.Members, u.Name) {
		return nil, noSuch("membership")
	}
	f.snapshot(u)
	g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == u.Name })
	return &iam.RemoveUserFromGroupOutput{}, nil
}

// CreatePolicy implements awsiam.API.
func (f *Fake) CreatePolicy(_ context.Context, in *iam.CreatePolicyInput, _ ...func(*iam.Options)) (*iam.CreatePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("CreatePolicy"); err != nil {
		return nil, err
	}
	path := aws.ToString(in.Path)
	if path == "" {
		path = "/"
	}
	arn := "arn:aws:iam::" + f.Account + ":policy" + path + aws.ToString(in.PolicyName)
	if f.s.Policies[arn] != nil {
		return nil, &types.EntityAlreadyExistsException{Message: aws.String("policy exists")}
	}
	tags := map[string]string{}
	for _, t := range in.Tags {
		tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	p := &Policy{ARN: arn, Name: aws.ToString(in.PolicyName), ID: f.id("ANPA"), Path: path, Tags: tags,
		Versions: []string{aws.ToString(in.PolicyDocument)}}
	f.s.Policies[arn] = p
	t := f.policyType(p)
	return &iam.CreatePolicyOutput{Policy: &t}, nil
}

// DeletePolicy implements awsiam.API (fails while attached or with extra versions).
func (f *Fake) DeletePolicy(_ context.Context, in *iam.DeletePolicyInput, _ ...func(*iam.Options)) (*iam.DeletePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("DeletePolicy"); err != nil {
		return nil, err
	}
	p, err := f.policy(in.PolicyArn)
	if err != nil {
		return nil, err
	}
	live := 0
	for _, v := range p.Versions {
		if v != "" {
			live++
		}
	}
	if f.attachments(p.ARN) > 0 || live > 1 {
		return nil, &types.DeleteConflictException{Message: aws.String("policy attached or has non-default versions")}
	}
	delete(f.s.Policies, p.ARN)
	return &iam.DeletePolicyOutput{}, nil
}

// DeletePolicyVersion implements awsiam.API (never the default version).
func (f *Fake) DeletePolicyVersion(_ context.Context, in *iam.DeletePolicyVersionInput, _ ...func(*iam.Options)) (*iam.DeletePolicyVersionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("DeletePolicyVersion"); err != nil {
		return nil, err
	}
	p, err := f.policy(in.PolicyArn)
	if err != nil {
		return nil, err
	}
	var n int
	if _, err := fmt.Sscanf(aws.ToString(in.VersionId), "v%d", &n); err != nil || n < 1 || n > len(p.Versions) || p.Versions[n-1] == "" {
		return nil, noSuch("policy version")
	}
	if n == len(p.Versions) {
		return nil, &types.DeleteConflictException{Message: aws.String("cannot delete the default version")}
	}
	p.Versions[n-1] = ""
	return &iam.DeletePolicyVersionOutput{}, nil
}
