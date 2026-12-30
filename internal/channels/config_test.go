package channels

import (
	"github.com/arush-sal/leasegate/internal/config"
	"strings"
	"testing"
)

func TestChannelConfig(t *testing.T) {
	c := config.Config{Env: config.EnvDev}
	c.Slack.Enabled = true
	if c.ValidateChannels(func(string) string { return "" }) == nil {
		t.Fatal("missing secret accepted")
	}
	c.Slack.SigningSecret = "test"
	c.Slack.ReplayWindow = 300000000000
	if err := c.ValidateChannels(func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	c.Slack.Endpoint = "https://example.com"
	if c.ValidateChannels(func(string) string { return "" }) == nil {
		t.Fatal("non-loopback accepted")
	}
	c.Slack.Endpoint = "http://127.0.0.1:1234/api"
	if err := c.ValidateChannels(func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	c.Env = config.EnvProduction
	c.Slack.Endpoint = ""
	if c.ValidateChannels(func(string) string { return "" }) == nil {
		t.Fatal("inline production secret accepted")
	}
	if err := c.ValidateChannels(func(k string) string {
		if k == "LEASEGATE_SLACK_SIGNING_SECRET_FILE" {
			return "/secret"
		}
		return ""
	}); err != nil {
		t.Fatal(err)
	}
}

func TestJiraConfigAndSecretFiles(t *testing.T) {
	c := config.Config{Env: config.EnvDev}
	c.Jira.Enabled = true
	if c.ValidateChannels(func(string) string { return "" }) == nil {
		t.Fatal("incomplete Jira enabled")
	}
	c.Jira.WebhookSecret = "webhook-test"
	c.Jira.BaseURL = "https://example.atlassian.net"
	c.Jira.CatalogField = "catalog"
	c.Jira.DurationField = "duration"
	c.Jira.ReasonField = "reason"
	if err := c.ValidateChannels(func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	c.Jira.StatusTracking = true
	if c.ValidateChannels(func(string) string { return "" }) == nil {
		t.Fatal("tracking without credentials")
	}
	c.Jira.APIUser = "worker"
	c.Jira.APIToken = "token-test"
	c.Env = config.EnvProduction
	if c.ValidateChannels(func(string) string { return "" }) == nil {
		t.Fatal("production inline Jira secrets accepted")
	}
	if err := c.ValidateChannels(func(k string) string {
		if strings.HasSuffix(k, "_FILE") {
			return "/secret"
		}
		return ""
	}); err != nil {
		t.Fatal(err)
	}
	c.Jira.BaseURL = "https://worker:secret@example.atlassian.net" //nolint:gosec // G101: test input; validation must reject userinfo
	if c.ValidateChannels(func(k string) string {
		if strings.HasSuffix(k, "_FILE") {
			return "/secret"
		}
		return ""
	}) == nil {
		t.Fatal("credentials in URL accepted")
	}
}
