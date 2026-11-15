package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunVersion(t *testing.T) {
	var o, e bytes.Buffer
	if code := run([]string{"version"}, &o, &e); code != 0 || !strings.HasPrefix(o.String(), "leasegate-web dev commit=none policy=none") {
		t.Fatalf("code=%d out=%q err=%q", code, o.String(), e.String())
	}
}

func TestRunBadFlagAndMissingDir(t *testing.T) {
	var o, e bytes.Buffer
	if code := run([]string{"-bogus"}, &o, &e); code != 2 {
		t.Fatalf("bad flag code=%d", code)
	}
	if code := run([]string{"-dir", t.TempDir() + "/nope"}, &o, &e); code != 1 {
		t.Fatalf("missing index code=%d", code)
	}
}
