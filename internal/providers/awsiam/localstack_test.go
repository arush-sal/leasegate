//go:build awslocal

package awsiam_test

import (
	"context"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/iampolicy"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
)

// localAccount is LocalStack's fixed default account.
const localAccount = "000000000000"

// localClient builds an IAM client for a loopback LocalStack only: static
// dummy credentials, no shared config or credential files, no default chain.
func localClient(t *testing.T) *iam.Client {
	t.Helper()
	ep := os.Getenv("LEASEGATE_TEST_AWS_ENDPOINT")
	if ep == "" {
		t.Skip("LEASEGATE_TEST_AWS_ENDPOINT unset (run make test-aws-local)")
	}
	u, err := url.Parse(ep)
	if ip := net.ParseIP(u.Hostname()); err != nil || ip == nil || !ip.IsLoopback() {
		t.Fatalf("refusing non-loopback endpoint %q", ep)
	}
	creds := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test", Source: "leasegate-localstack-dummy"}, nil
	})
	return iam.New(iam.Options{Region: "us-east-1", Credentials: creds, BaseEndpoint: aws.String(ep)})
}

// TestLocalStackLifecycle is the optional smoke test of the real SDK
// wiring (request shapes, URL-encoded documents, error codes) against
// LocalStack. It is never part of make test and never reaches AWS.
func TestLocalStackLifecycle(t *testing.T) {
	ctx := context.Background()
	c := localClient(t)
	sfx := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	user, group, role := "alice-"+sfx, "devs-"+sfx, "admin-"+sfx
	must := func(_ any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Fixture setup uses the raw client (LocalStack only); the adapter itself
	// has no user/group/role creation calls.
	u, err := c.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(user)})
	must(u, err)
	pol, err := c.CreatePolicy(ctx, &iam.CreatePolicyInput{PolicyName: aws.String("read-" + sfx), PolicyDocument: aws.String(readS3)})
	must(pol, err)
	must(c.CreateGroup(ctx, &iam.CreateGroupInput{GroupName: aws.String(group)}))
	must(c.AttachGroupPolicy(ctx, &iam.AttachGroupPolicyInput{GroupName: aws.String(group), PolicyArn: pol.Policy.Arn}))
	must(c.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(role),
		AssumeRolePolicyDocument: aws.String(trustDoc(`{"AWS":"arn:aws:iam::` + localAccount + `:root"}`))}))

	p := awsiam.New(localAccount, c)
	rs, err := providers.DiscoverAll(ctx, p, providers.Scope{Provider: domain.ProviderAWS, ScopeKey: localAccount})
	if err != nil {
		t.Fatal(err)
	}
	if byKey(rs)[awsiam.UserKey(localAccount, user)].ProviderIDs[awsiam.IDUniqueID] != aws.ToString(u.User.UserId) {
		t.Fatal("discovered user unique ID mismatch")
	}
	d, _ := iampolicy.Parse(custom)
	for _, c := range []struct {
		edge string
		ent  domain.Entitlement
	}{
		{"aws/" + localAccount + "/iam/user-policy/" + user + "/" + aws.ToString(pol.Policy.Arn), entPolicy},
		{"aws/" + localAccount + "/iam/group-member/" + group + "/" + user, entGroup},
		{"aws/" + localAccount + "/iam/user-custom-policy/" + user + "/" + strings.TrimPrefix(d.Hash, "sha256:"), entCustom},
		{"aws/" + localAccount + "/iam/user-assume/" + user + "/" + role, entAssume},
	} {
		e, _ := awsiam.ParseEdgeKey(c.edge)
		op := providers.Operation{ID: uuid.New(), Kind: providers.OpApply, Entitlement: c.ent, PrincipalID: aws.ToString(u.User.UserId),
			Target: providers.Target{Provider: domain.ProviderAWS, EdgeKey: c.edge, ResourceKeys: e.ParentKeys(), PrincipalID: aws.ToString(u.User.UserId)}}
		if r, err := p.Apply(ctx, op); err != nil || r.Outcome != providers.OutcomeApplied {
			t.Fatalf("%s: apply %+v %v", c.edge, r, err)
		}
		if v, err := p.VerifyApply(ctx, op); err != nil || !v.MatchesExpected {
			t.Fatalf("%s: verify %+v %v", c.edge, v, err)
		}
		if _, err := p.Review(ctx, op.Target, c.ent); err != nil {
			t.Fatalf("%s: review %v", c.edge, err)
		}
		op.Kind = providers.OpRevoke
		if _, err := p.Revoke(ctx, op); err != nil {
			t.Fatalf("%s: revoke %v", c.edge, err)
		}
		if v, err := p.VerifyRevoke(ctx, op); err != nil || v.Present {
			t.Fatalf("%s: verify revoke %+v %v", c.edge, v, err)
		}
	}
	if diffs, err := p.Reconcile(ctx, providers.Scope{Provider: domain.ProviderAWS, ScopeKey: localAccount}); err != nil || len(diffs) != 0 {
		t.Fatalf("reconcile after cleanup: %+v %v", diffs, err)
	}
}
