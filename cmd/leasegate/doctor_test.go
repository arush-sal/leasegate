package main

import (
	"bytes"
	"strings"
	"testing"
)

// Without a valid configuration every operational subcommand fails closed
// and names the problem, never a value.
func TestSubcommandsRefuseInvalidConfig(t *testing.T) {
	t.Setenv("LEASEGATE_DATABASE_URL", "postgres://user:hunter2@127.0.0.1:1/x")
	for _, sub := range []string{"worker", "migrate", "doctor"} {
		var o, e bytes.Buffer
		if code := run([]string{sub}, &o, &e); code != 1 {
			t.Errorf("%s: exit %d, want 1", sub, code)
		}
		if !strings.Contains(o.String()+e.String(), "LEASEGATE_PUBLIC_URL") {
			t.Errorf("%s: output does not name the bad variable: %q", sub, o.String()+e.String())
		}
		if strings.Contains(o.String()+e.String(), "hunter2") {
			t.Errorf("%s leaked a secret", sub)
		}
	}
}

func TestMigrateUsage(t *testing.T) {
	var o, e bytes.Buffer
	if code := run([]string{"migrate", "sideways"}, &o, &e); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

// Production with the mock provider never passes doctor (or config).
func TestDoctorRefusesProductionMock(t *testing.T) {
	t.Setenv("LEASEGATE_ENV", "production")
	t.Setenv("LEASEGATE_DATABASE_URL", "postgres://127.0.0.1:1/x")
	t.Setenv("LEASEGATE_PUBLIC_URL", "https://leasegate.example.com")
	var o, e bytes.Buffer
	if code := run([]string{"doctor"}, &o, &e); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(o.String(), "FAIL config") || !strings.Contains(o.String(), "mock provider is not allowed in production") {
		t.Fatalf("output %q", o.String())
	}
}
