package config

import (
	"errors"
	"fmt"
	"net/url"
	"time"
)

// ValidateChannels also checks secret provenance, which is unavailable after
// Load. Call with the same getenv used by Load; errors name variables only.
func (c Config) ValidateChannels(getenv func(string) string) error {
	errs := c.validateChannels()
	if c.Env != EnvDev {
		for name, value := range map[string]string{"SLACK_SIGNING_SECRET": c.Slack.SigningSecret, "SLACK_BOT_TOKEN": c.Slack.BotToken, "JIRA_WEBHOOK_SECRET": c.Jira.WebhookSecret, "JIRA_API_TOKEN": c.Jira.APIToken} {
			key := "LEASEGATE_" + name
			if value != "" && (getenv(key) != "" || getenv(key+"_FILE") == "") {
				errs = append(errs, fmt.Errorf("%s: production requires _FILE", key))
			}
		}
	}
	return errors.Join(errs...)
}
func (c Config) validateChannels() []error {
	var errs []error
	bad := func(name, msg string) { errs = append(errs, fmt.Errorf("LEASEGATE_%s: %s", name, msg)) }
	if c.Slack.Enabled {
		if c.Slack.SigningSecret == "" {
			bad("SLACK_SIGNING_SECRET", "required")
		}
		if c.Slack.ReplayWindow <= 0 || c.Slack.ReplayWindow > 5*time.Minute {
			bad("SLACK_REPLAY_WINDOW", "must be positive and at most 5m")
		}
	}
	if c.Jira.Enabled {
		if c.Jira.WebhookSecret == "" {
			bad("JIRA_WEBHOOK_SECRET", "required")
		}
		if c.Jira.CatalogField == "" || c.Jira.DurationField == "" || c.Jira.ReasonField == "" {
			bad("JIRA_CATALOG_FIELD", "catalog, duration and reason field ids required")
		}
		if c.Jira.BaseURL == "" {
			bad("JIRA_BASE_URL", "required")
		}
		if c.Jira.StatusTracking && (c.Jira.APIUser == "" || c.Jira.APIToken == "") {
			bad("JIRA_API_TOKEN", "status tracking requires API user and token")
		}
	}
	if ep := c.Slack.Endpoint; ep != "" && ep != "https://slack.com/api" {
		u, err := url.Parse(ep)
		if err != nil || !channelLoopback(c, u) {
			bad("SLACK_ENDPOINT", "override requires dev loopback URL")
		}
	}
	if ep := c.Jira.BaseURL; ep != "" {
		u, err := url.Parse(ep)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" || u.Opaque != "" || (u.Scheme != "https" && !channelLoopback(c, u)) {
			bad("JIRA_BASE_URL", "requires HTTPS or dev loopback URL")
		}
	}
	return errs
}
func channelLoopback(c Config, u *url.URL) bool {
	return c.Env == EnvDev && u != nil && loopback(u) && (u.Scheme == "http" || u.Scheme == "https") && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.Opaque == ""
}
