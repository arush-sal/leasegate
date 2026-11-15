package iampolicy_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/iampolicy"
)

const (
	acct    = "111122223333"
	userARN = "arn:aws:iam::" + acct + ":user/alice"
	userID  = "AIDAEXAMPLEALICE"
)

func mustParse(t *testing.T, doc string) iampolicy.Document {
	t.Helper()
	d, err := iampolicy.Parse(doc)
	if err != nil {
		t.Fatalf("Parse(%s): %v", doc, err)
	}
	return d
}

func TestParse(t *testing.T) {
	d := mustParse(t, `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"S3:GetObject","Resource":"arn:aws:s3:::b/*"}}`)
	if len(d.Statements) != 1 || !slices.Equal(d.Statements[0].Actions, []string{"S3:GetObject"}) ||
		!slices.Equal(d.Statements[0].Resources, []string{"arn:aws:s3:::b/*"}) || d.Statements[0].Effect != "Allow" {
		t.Fatalf("single-string forms not normalized: %+v", d)
	}
	// Whitespace and key order never change the canonical form or hash.
	d2 := mustParse(t, "{\n \"Statement\" : [ {\"Resource\":[\"arn:aws:s3:::b/*\"],\"Action\":[\"S3:GetObject\"],\"Effect\":\"Allow\"} ],\"Version\":\"2012-10-17\"}")
	d3 := mustParse(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["S3:GetObject"],"Resource":["arn:aws:s3:::b/*"]}]}`)
	if d2.Hash != d3.Hash || d2.Canonical != d3.Canonical || !strings.HasPrefix(d2.Hash, "sha256:") || len(d2.Hash) != 71 {
		t.Fatalf("canonical forms differ: %q %q", d2.Canonical, d3.Canonical)
	}
	if d.Hash == d3.Hash {
		t.Fatal("string and array source forms must stay distinct documents (canonical JSON of the source)")
	}
	if c := mustParse(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}]}`); !c.Statements[0].HasConditions {
		t.Fatal("Condition not recorded")
	}

	for name, doc := range map[string]string{
		"not json":             `{`,
		"trailing garbage":     `{"Version":"2012-10-17","Statement":[]} x`,
		"old version":          `{"Version":"2008-10-17","Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`,
		"no version":           `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`,
		"empty statements":     `{"Version":"2012-10-17","Statement":[]}`,
		"principal":            `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"*"}}`,
		"not principal":        `{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotPrincipal":{"AWS":"x"},"Action":"s3:*","Resource":"*"}}`,
		"bad effect":           `{"Version":"2012-10-17","Statement":{"Effect":"allow","Action":"s3:*","Resource":"*"}}`,
		"action and not":       `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*","NotAction":"iam:*","Resource":"*"}}`,
		"no action":            `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Resource":"*"}}`,
		"resource and not":     `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","NotResource":"x"}}`,
		"no resource":          `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*"}}`,
		"unknown element":      `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Foo":1}}`,
		"unknown top level":    `{"Version":"2012-10-17","Foo":1,"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`,
		"miscased element":     `{"Version":"2012-10-17","Statement":{"effect":"Allow","Action":"s3:*","Resource":"*"}}`,
		"duplicate key":        `{"Version":"2012-10-17","Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`,
		"empty action":         `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":[],"Resource":"*"}}`,
		"bad action":           `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3 get","Resource":"*"}}`,
		"number action":        `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":1,"Resource":"*"}}`,
		"blank resource":       `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*","Resource":" "}}`,
		"condition not obj":    `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":"x"}}`,
		"statement not obj":    `{"Version":"2012-10-17","Statement":["x"]}`,
		"oversized":            `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"` + strings.Repeat("a", iampolicy.MaxDocumentChars) + `"}}`,
		"top level not object": `[]`,
	} {
		if _, err := iampolicy.Parse(doc); !errors.Is(err, iampolicy.ErrInvalidDocument) {
			t.Errorf("%s: err = %v, want ErrInvalidDocument", name, err)
		}
	}
	// The size limit counts non-whitespace characters only.
	pad := strings.Repeat(" ", iampolicy.MaxDocumentChars)
	mustParse(t, `{"Version":"2012-10-17",`+pad+`"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`)
}

func codes(ws []iampolicy.Warning) []iampolicy.WarningCode {
	var out []iampolicy.WarningCode
	for _, w := range ws {
		out = append(out, w.Code)
	}
	return out
}

func TestAnalyze(t *testing.T) {
	exact := mustParse(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","S3:ListBucket"],"Resource":["arn:aws:s3:::b","arn:aws:s3:::b"]}]}`)
	a := iampolicy.Analyze(exact, nil)
	if a.RequiresAck || len(a.Warnings) != 0 || a.AnalyzerVersion != iampolicy.AnalyzerVersion || a.DocumentHash != exact.Hash {
		t.Fatalf("exact policy: %+v", a)
	}
	if len(a.Services) != 1 || a.Services[0].Service != "s3" || !slices.Equal(a.Services[0].Actions, []string{"s3:getobject", "s3:listbucket"}) ||
		a.Services[0].Wildcard || !slices.Equal(a.Resources, []string{"arn:aws:s3:::b"}) {
		t.Fatalf("summary %+v", a)
	}
	if b := iampolicy.Analyze(exact, nil); b.Digest != a.Digest || !strings.HasPrefix(a.Digest, "sha256:") {
		t.Fatal("digest not deterministic")
	}

	for name, c := range map[string]struct {
		doc  string
		req  *iampolicy.Requested
		want []iampolicy.WarningCode
		ack  bool
	}{
		"wildcard action and resource": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}}`, nil,
			[]iampolicy.WarningCode{iampolicy.WarnWildcardAction, iampolicy.WarnWildcardResource}, true},
		"star star escalates": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`, nil,
			[]iampolicy.WarningCode{iampolicy.WarnWildcardAction, iampolicy.WarnWildcardResource, iampolicy.WarnPrivilegeEscalation}, true},
		"not action": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":"iam:*","Resource":"arn:aws:s3:::b"}}`, nil,
			[]iampolicy.WarningCode{iampolicy.WarnNotAction}, true},
		"not action escalates": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":"s3:*","Resource":"arn:aws:s3:::b"}}`, nil,
			[]iampolicy.WarningCode{iampolicy.WarnNotAction, iampolicy.WarnPrivilegeEscalation}, true},
		"not resource": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","NotResource":"arn:aws:s3:::b"}}`, nil,
			[]iampolicy.WarningCode{iampolicy.WarnNotResource}, true},
		"condition": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b","Condition":{"Bool":{"aws:SecureTransport":"true"}}}}`, nil,
			[]iampolicy.WarningCode{iampolicy.WarnConditionUnverified}, true},
		"pass role": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"IAM:PassRole","Resource":"arn:aws:iam::111122223333:role/x"}}`, nil,
			[]iampolicy.WarningCode{iampolicy.WarnPrivilegeEscalation}, true},
		"deny only advisory": {`{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}`, nil,
			[]iampolicy.WarningCode{iampolicy.WarnDenyStatement}, false},
		"within request": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/x"}}`,
			&iampolicy.Requested{Actions: []string{"s3:Get*"}, Resources: []string{"arn:aws:s3:::b/*"}}, nil, false},
		"broader action": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::b/x"}}`,
			&iampolicy.Requested{Actions: []string{"s3:GetObject"}, Resources: []string{"arn:aws:s3:::b/x"}},
			[]iampolicy.WarningCode{iampolicy.WarnBroaderThanRequested}, true},
		"broader resource glob": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}}`,
			&iampolicy.Requested{Actions: []string{"s3:GetObject"}, Resources: []string{"arn:aws:s3:::b/x*"}},
			[]iampolicy.WarningCode{iampolicy.WarnWildcardResource, iampolicy.WarnBroaderThanRequested}, true},
		"question mark inside star": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObjec?","Resource":"arn:aws:s3:::b"}}`,
			&iampolicy.Requested{Actions: []string{"s3:Get*"}, Resources: []string{"arn:aws:s3:::b"}},
			[]iampolicy.WarningCode{iampolicy.WarnWildcardAction}, true},
		"star not inside question": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:Get*","Resource":"arn:aws:s3:::b"}}`,
			&iampolicy.Requested{Actions: []string{"s3:Get?"}, Resources: []string{"arn:aws:s3:::b"}},
			[]iampolicy.WarningCode{iampolicy.WarnWildcardAction, iampolicy.WarnBroaderThanRequested}, true},
		"not action always broader": {`{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":"s3:*","Resource":"arn:aws:s3:::b"}}`,
			&iampolicy.Requested{Actions: []string{"*"}, Resources: []string{"*"}},
			[]iampolicy.WarningCode{iampolicy.WarnNotAction, iampolicy.WarnBroaderThanRequested, iampolicy.WarnPrivilegeEscalation}, true},
	} {
		got := iampolicy.Analyze(mustParse(t, c.doc), c.req)
		if !slices.Equal(codes(got.Warnings), c.want) || got.RequiresAck != c.ack {
			t.Errorf("%s: warnings %v ack %t, want %v ack %t", name, codes(got.Warnings), got.RequiresAck, c.want, c.ack)
		}
	}

	if u := iampolicy.Analyze(iampolicy.Document{}, nil); !u.RequiresAck || !slices.Equal(codes(u.Warnings), []iampolicy.WarningCode{iampolicy.WarnUnverifiedScope}) {
		t.Fatalf("empty document: %+v, want UNVERIFIED_SCOPE", u)
	}
	req := &iampolicy.Requested{Actions: []string{"s3:GetObject"}, Resources: []string{"arn:aws:s3:::b"}}
	if iampolicy.Analyze(exact, req).Digest == iampolicy.Analyze(exact, nil).Digest {
		t.Fatal("a broader-than-requested finding must change the digest")
	}
}

type fakeSim struct {
	res []iampolicy.SimulationResult
	err error
	got []string
}

func (f *fakeSim) SimulateCustomPolicy(_ context.Context, doc string, actions, resources []string) ([]iampolicy.SimulationResult, error) {
	f.got = append(append([]string{doc}, actions...), resources...)
	return f.res, f.err
}

func TestSimulate(t *testing.T) {
	ctx := context.Background()
	d := mustParse(t, `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["s3:GetObject","s3:List*"],"Resource":"arn:aws:s3:::b"}}`)
	a := iampolicy.Analyze(d, nil)
	if w := iampolicy.Simulate(ctx, nil, d, a); !slices.Equal(codes(w), []iampolicy.WarningCode{iampolicy.WarnSimulatorUnavailable}) {
		t.Fatalf("nil simulator: %v", w)
	}
	if w := iampolicy.Simulate(ctx, &fakeSim{err: errors.New("throttled")}, d, a); !slices.Equal(codes(w), []iampolicy.WarningCode{iampolicy.WarnSimulatorUnavailable}) {
		t.Fatalf("failing simulator: %v", w)
	}
	s := &fakeSim{res: []iampolicy.SimulationResult{{Action: "s3:getobject", Resource: "arn:aws:s3:::b", Decision: "implicitDeny"}}}
	if w := iampolicy.Simulate(ctx, s, d, a); !slices.Equal(codes(w), []iampolicy.WarningCode{iampolicy.WarnSimulatorDenied}) {
		t.Fatalf("denied: %v", w)
	}
	if !slices.Equal(s.got, []string{d.Canonical, "s3:getobject", "arn:aws:s3:::b"}) {
		t.Fatalf("simulated %q: only concrete actions are simulated", s.got)
	}
	if w := iampolicy.Simulate(ctx, &fakeSim{res: []iampolicy.SimulationResult{{Decision: "allowed"}}}, d, a); len(w) != 0 {
		t.Fatalf("allowed: %v", w)
	}
	before := a.Digest
	_ = iampolicy.Simulate(ctx, s, d, a)
	if a.Digest != before {
		t.Fatal("Simulate changed the analysis")
	}
}

func trust(stmts string) string { return `{"Version":"2012-10-17","Statement":[` + stmts + `]}` }

func TestAnalyzeTrust(t *testing.T) {
	for name, c := range map[string]struct {
		doc  string
		want iampolicy.TrustVerdict
	}{
		"root delegates":  {trust(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:AssumeRole"}`), iampolicy.TrustDelegatesToAccount},
		"bare account":    {trust(`{"Effect":"Allow","Principal":{"AWS":"` + acct + `"},"Action":["sts:AssumeRole","sts:TagSession"]}`), iampolicy.TrustDelegatesToAccount},
		"names user arn":  {trust(`{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::` + acct + `:root","` + userARN + `"]},"Action":"sts:AssumeRole"}`), iampolicy.TrustNamesPrincipal},
		"names unique id": {trust(`{"Effect":"Allow","Principal":{"AWS":"` + userID + `"},"Action":"sts:*"}`), iampolicy.TrustNamesPrincipal},
		"condition":       {trust(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:AssumeRole","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`), iampolicy.TrustUnverified},
		"not principal":   {trust(`{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:AssumeRole"}`), iampolicy.TrustUnverified},
		"deny":            {trust(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:AssumeRole"},{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}`), iampolicy.TrustUnverified},
		"wildcard":        {trust(`{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`), iampolicy.TrustUnverified},
		"not action":      {trust(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"NotAction":"sts:TagSession"}`), iampolicy.TrustUnverified},
		"service only":    {trust(`{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`), iampolicy.TrustOutOfScope},
		"other account":   {trust(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}`), iampolicy.TrustOutOfScope},
		"federated":       {trust(`{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:AssumeRoleWithWebIdentity"}`), iampolicy.TrustOutOfScope},
		"other user":      {trust(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:user/bob"},"Action":"sts:AssumeRole"}`), iampolicy.TrustRejects},
		"other action":    {trust(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:TagSession"}`), iampolicy.TrustRejects},
	} {
		got, err := iampolicy.AnalyzeTrust(c.doc, acct, userARN, userID)
		if err != nil || got.Verdict != c.want || got.Detail == "" {
			t.Errorf("%s: %+v, %v, want %s", name, got, err, c.want)
		}
	}
	for name, doc := range map[string]string{
		"not json":     `{`,
		"no statement": `{"Version":"2012-10-17","Statement":[]}`,
		"resource":     trust(`{"Effect":"Allow","Principal":{"AWS":"` + acct + `"},"Action":"sts:AssumeRole","Resource":"*"}`),
		"no principal": trust(`{"Effect":"Allow","Action":"sts:AssumeRole"}`),
	} {
		got, err := iampolicy.AnalyzeTrust(doc, acct, userARN, userID)
		if !errors.Is(err, iampolicy.ErrInvalidDocument) || got.Verdict != iampolicy.TrustUnverified {
			t.Errorf("%s: %+v, %v, want UNVERIFIED and ErrInvalidDocument", name, got, err)
		}
	}
}
