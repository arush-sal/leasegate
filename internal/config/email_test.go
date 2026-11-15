package config_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
)

func TestEmailAndApprovalConfig(t *testing.T) {
	with := func(kv map[string]string) map[string]string {
		m := dev()
		maps.Copy(m, kv)
		return m
	}
	ok := map[string]string{"LEASEGATE_EMAIL_ENABLED": "true", "LEASEGATE_EMAIL_SMTP_ADDR": "127.0.0.1:1025", "LEASEGATE_EMAIL_FROM": "LeaseGate <lg@example.com>"}
	c, err := config.Load(env(with(ok)))
	if err != nil || !c.Email.Enabled || c.Email.From != "LeaseGate <lg@example.com>" {
		t.Fatalf("valid email config: %+v %v", c.Email, err)
	}
	for name, tc := range map[string]struct {
		kv   map[string]string
		want string
	}{
		"no addr":          {map[string]string{"LEASEGATE_EMAIL_SMTP_ADDR": ""}, "LEASEGATE_EMAIL_SMTP_ADDR"},
		"addr no port":     {map[string]string{"LEASEGATE_EMAIL_SMTP_ADDR": "smtp.example.com"}, "LEASEGATE_EMAIL_SMTP_ADDR"},
		"bad from":         {map[string]string{"LEASEGATE_EMAIL_FROM": "not an address"}, "LEASEGATE_EMAIL_FROM"},
		"user no password": {map[string]string{"LEASEGATE_EMAIL_USERNAME": "u"}, "LEASEGATE_EMAIL_PASSWORD"},
		"reminder > timeout": {map[string]string{"LEASEGATE_APPROVAL_TIMEOUT": "1h", "LEASEGATE_APPROVAL_REMINDER_EVERY": "2h"},
			"LEASEGATE_APPROVAL_REMINDER_EVERY"},
		"emergency cap too high": {map[string]string{"LEASEGATE_EMERGENCY_MAX_PER_DAY": "25"}, "LEASEGATE_EMERGENCY_MAX_PER_DAY"},
	} {
		kv := with(ok)
		maps.Copy(kv, tc.kv)
		if tc.kv["LEASEGATE_EMAIL_SMTP_ADDR"] == "" && name == "no addr" {
			delete(kv, "LEASEGATE_EMAIL_SMTP_ADDR")
		}
		_, err := config.Load(env(kv))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		}
	}
	// Production: SMTP credentials only over STARTTLS; the password is never echoed.
	prod := with(ok)
	maps.Copy(prod, map[string]string{"LEASEGATE_EMAIL_USERNAME": "u", "LEASEGATE_EMAIL_PASSWORD": "hunter2-secret"})
	prod["LEASEGATE_ENV"] = "production"
	_, err = config.Load(env(prod))
	if err == nil || !strings.Contains(err.Error(), "LEASEGATE_EMAIL_START_TLS") || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("production plaintext SMTP auth: %v", err)
	}
}
