package awsiam_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
)

const acct = "111122223333"

var hash = strings.Repeat("ab", 32)

func TestEdgeKeyRoundTrip(t *testing.T) {
	for _, c := range []struct {
		key     string
		parents []string
		kind    string
		ok      bool // requestable
	}{
		{"aws/" + acct + "/iam/user-policy/alice/arn:aws:iam::aws:policy/ReadOnlyAccess",
			[]string{"aws/" + acct + "/iam/user/alice", "aws/" + acct + "/iam/policy/arn:aws:iam::aws:policy/ReadOnlyAccess", "aws/" + acct},
			awsiam.KindUserPolicy, true},
		{"aws/" + acct + "/iam/user-policy/alice/arn:aws:iam::" + acct + ":policy/team/x/Dev",
			[]string{"aws/" + acct + "/iam/user/alice", "aws/" + acct + "/iam/policy/arn:aws:iam::" + acct + ":policy/team/x/Dev", "aws/" + acct},
			awsiam.KindUserPolicy, true},
		{"aws/" + acct + "/iam/group-member/Devs/alice",
			[]string{"aws/" + acct + "/iam/group/Devs", "aws/" + acct + "/iam/user/alice", "aws/" + acct}, awsiam.KindGroupMember, true},
		{"aws/" + acct + "/iam/user-custom-policy/alice/" + hash,
			[]string{"aws/" + acct + "/iam/user/alice", "aws/" + acct}, awsiam.KindCustomPolicy, true},
		{"aws/" + acct + "/iam/user-assume/alice/Admin",
			[]string{"aws/" + acct + "/iam/user/alice", "aws/" + acct + "/iam/role/Admin", "aws/" + acct}, awsiam.KindRoleAssume, true},
		{"aws/" + acct + "/iam/group-policy/Devs/arn:aws:iam::aws:policy/ReadOnlyAccess",
			[]string{"aws/" + acct + "/iam/group/Devs", "aws/" + acct + "/iam/policy/arn:aws:iam::aws:policy/ReadOnlyAccess", "aws/" + acct}, "", false},
		{"aws/" + acct + "/iam/role-policy/Admin/arn:aws:iam::aws:policy/ReadOnlyAccess",
			[]string{"aws/" + acct + "/iam/role/Admin", "aws/" + acct + "/iam/policy/arn:aws:iam::aws:policy/ReadOnlyAccess", "aws/" + acct}, "", false},
	} {
		e, err := awsiam.ParseEdgeKey(c.key)
		if err != nil {
			t.Fatalf("%s: %v", c.key, err)
		}
		if e.Key() != c.key {
			t.Errorf("round trip %s -> %s", c.key, e.Key())
		}
		if !slices.Equal(e.ParentKeys(), c.parents) {
			t.Errorf("%s parents = %v, want %v", c.key, e.ParentKeys(), c.parents)
		}
		if e.Requestable() != c.ok {
			t.Errorf("%s requestable = %v", c.key, e.Requestable())
		}
		if k, _ := e.Entitlement(); k != c.kind {
			t.Errorf("%s entitlement kind = %q, want %q", c.key, k, c.kind)
		}
	}
}

func TestEdgeKeyRejects(t *testing.T) {
	for _, k := range []string{
		"", "aws", "aws/" + acct, "aws/11112222333/iam/group-member/g/u", "mock/" + acct + "/iam/group-member/g/u",
		"aws/" + acct + "/eks/group-member/g/u", "aws/" + acct + "/iam/unknown/g/u",
		"aws/" + acct + "/iam/group-member/g", "aws/" + acct + "/iam/group-member/g/u/extra",
		"aws/" + acct + "/iam/group-member/g!/u", "aws/" + acct + "/iam/group-member//u",
		"aws/" + acct + "/iam/user-policy/u/arn:aws:iam::999988887777:policy/x", // other account's policy
		"aws/" + acct + "/iam/user-policy/u/not-an-arn",
		"aws/" + acct + "/iam/user-custom-policy/u/" + strings.ToUpper(hash),
		"aws/" + acct + "/iam/user-custom-policy/u/abc",
		"aws/" + acct + "/iam/user-assume/u/" + strings.Repeat("r", 65),
	} {
		if _, err := awsiam.ParseEdgeKey(k); !errors.Is(err, awsiam.ErrInvalidKey) {
			t.Errorf("ParseEdgeKey(%q) err = %v, want ErrInvalidKey", k, err)
		}
	}
}

func TestResourceKeys(t *testing.T) {
	for _, c := range []struct {
		key string
		typ awsiam.ResourceType
		id  string
	}{
		{awsiam.AccountKey(acct), awsiam.TypeAccount, acct},
		{awsiam.UserKey(acct, "alice"), awsiam.TypeUser, "alice"},
		{awsiam.GroupKey(acct, "Devs"), awsiam.TypeGroup, "Devs"},
		{awsiam.RoleKey(acct, "Admin"), awsiam.TypeRole, "Admin"},
		{awsiam.PolicyKey(acct, "arn:aws:iam::aws:policy/a/b"), awsiam.TypePolicy, "arn:aws:iam::aws:policy/a/b"},
	} {
		a, typ, id, err := awsiam.ParseResourceKey(c.key)
		if err != nil || a != acct || typ != c.typ || id != c.id {
			t.Errorf("ParseResourceKey(%q) = %q %q %q %v", c.key, a, typ, id, err)
		}
	}
	if _, _, _, err := awsiam.ParseResourceKey("aws/" + acct + "/iam/user-policy/u/arn:aws:iam::aws:policy/x"); err == nil {
		t.Error("edge key parsed as a resource key")
	}
}

// Phase 2 contract stub: the adapter and the review builder fail closed.
func TestStubFailsClosed(t *testing.T) {
	var p providers.Provider = awsiam.New()
	if _, err := p.Discover(context.Background(), providers.Scope{Provider: domain.ProviderAWS, ScopeKey: acct}); !errors.Is(err, providers.ErrPermanent) {
		t.Fatalf("Discover err = %v, want permanent", err)
	}
	if _, err := p.Apply(context.Background(), providers.Operation{}); !errors.Is(err, awsiam.ErrNotImplemented) {
		t.Fatalf("Apply err = %v, want ErrNotImplemented", err)
	}
	r, err := awsiam.BuildReview(awsiam.ReviewInput{})
	if err == nil || !r.RequiresAck || r.Residual.MaxSeconds == 0 {
		t.Fatalf("BuildReview = %+v, %v; want error, RequiresAck and worst-case residual", r, err)
	}
}
