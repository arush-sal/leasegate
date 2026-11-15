package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"version"}, 0, "leasegate dev commit=none policy=sha256:"},
		{nil, 2, ""},
		{[]string{"bogus"}, 2, ""},
		{[]string{"serve", "-bogus"}, 2, ""},
		{[]string{"worker"}, 1, ""},
		{[]string{"migrate"}, 1, ""},
		{[]string{"doctor"}, 1, ""},
	} {
		var o, e bytes.Buffer
		if got := run(tc.args, &o, &e); got != tc.code {
			t.Errorf("run(%v) = %d, want %d", tc.args, got, tc.code)
		}
		if !strings.HasPrefix(o.String(), tc.out) {
			t.Errorf("run(%v) stdout = %q, want prefix %q", tc.args, o.String(), tc.out)
		}
	}
}

// version prints the digest of the bundle actually embedded, and refuses to
// run when the build-time expected digest (-X main.policyDigest) disagrees.
func TestVersionPolicyDigest(t *testing.T) {
	want, err := policy.Digest(policies.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer func(old string) { policyDigest = old }(policyDigest)
	for _, tc := range []struct {
		expected string
		code     int
	}{{"none", 0}, {want, 0}, {"sha256:stale", 1}} {
		policyDigest = tc.expected
		var o, e bytes.Buffer
		code := run([]string{"version"}, &o, &e)
		if code != tc.code {
			t.Fatalf("expected %q: exit %d, want %d (stderr %q)", tc.expected, code, tc.code, e.String())
		}
		if code == 0 && !strings.Contains(o.String(), " policy="+want+" ") {
			t.Fatalf("expected %q: stdout %q lacks embedded digest %s", tc.expected, o.String(), want)
		}
		if code != 0 && o.Len() != 0 {
			t.Fatalf("mismatch printed a version line: %q", o.String())
		}
	}
}
