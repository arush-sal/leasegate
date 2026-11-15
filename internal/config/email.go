package config

import (
	"fmt"
	"net"
	"net/mail"
)

// maxEmergencyPerDay bounds LEASEGATE_EMERGENCY_MAX_PER_DAY (FLOW-004).
const maxEmergencyPerDay = 10

// validatePhase5 checks the approval, emergency and email settings
// (workstream A). Errors name the variable, never a value.
func (c Config) validatePhase5() []error {
	var errs []error
	bad := func(name, msg string) { errs = append(errs, fmt.Errorf("LEASEGATE_%s: %s", name, msg)) }
	if c.Approval.ReminderEvery > c.Approval.Timeout {
		bad("APPROVAL_REMINDER_EVERY", "must not exceed LEASEGATE_APPROVAL_TIMEOUT")
	}
	if c.Emergency.MaxPerDay > maxEmergencyPerDay {
		bad("EMERGENCY_MAX_PER_DAY", fmt.Sprintf("must be at most %d", maxEmergencyPerDay))
	}
	e := c.Email
	if !e.Enabled {
		return errs
	}
	if host, port, err := net.SplitHostPort(e.SMTPAddr); err != nil || host == "" || port == "" {
		bad("EMAIL_SMTP_ADDR", "host:port required")
	}
	if _, err := mail.ParseAddress(e.From); err != nil {
		bad("EMAIL_FROM", "an RFC 5322 address required")
	}
	if (e.Username == "") != (e.Password == "") {
		bad("EMAIL_PASSWORD", "LEASEGATE_EMAIL_USERNAME and LEASEGATE_EMAIL_PASSWORD(_FILE) are set together")
	}
	if c.Env == EnvProduction && e.Username != "" && !e.StartTLS {
		bad("EMAIL_START_TLS", "required in production when SMTP credentials are set")
	}
	return errs
}
