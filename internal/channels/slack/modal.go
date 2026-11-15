package slack

import (
	"context"
	"errors"
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"strings"
)

// NewModalOpener constructs a worker-side Slack views.open capability. A
// deployment may expose this narrow operation to the API without sharing
// the bot credential; it must authenticate that internal transport.
func NewModalOpener(endpoint, botToken string) func(context.Context, string, map[string]any) error {
	if endpoint == "" {
		endpoint = "https://slack.com/api"
	}
	return func(ctx context.Context, trigger string, view map[string]any) error {
		if botToken == "" {
			return errors.New("slack: modal credential unavailable")
		}
		return channelhttp.Post(ctx, strings.TrimRight(endpoint, "/")+"/views.open", botToken, "", "", map[string]any{"trigger_id": trigger, "view": view}, true)
	}
}
