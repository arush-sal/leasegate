package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"version"}, 0, "leasegate dev commit=none policy=none ui="},
		{nil, 2, ""},
		{[]string{"bogus"}, 2, ""},
		{[]string{"serve", "-bogus"}, 2, ""},
		{[]string{"worker"}, 1, ""},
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
