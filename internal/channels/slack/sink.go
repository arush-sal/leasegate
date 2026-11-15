package slack

import (
	"context"
	"errors"
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"github.com/arush-sal/leasegate/internal/notify"
	"strings"
)

// Sink is part of the channels package API.
type Sink struct{ endpoint, token string }

var _ notify.Sink = (*Sink)(nil)

// NewSink is wired by the worker; the bot credential is never included in a notification.
func NewSink(endpoint, botToken string) *Sink {
	if endpoint == "" {
		endpoint = "https://slack.com/api"
	}
	return &Sink{strings.TrimRight(endpoint, "/"), botToken}
}

// Channel is part of the channels package API.
func (*Sink) Channel() string { return "slack" }

// Deliver is part of the channels package API.
func (s *Sink) Deliver(ctx context.Context, n notify.Notification) error {
	if n.Recipient.SlackUserID == "" {
		return nil
	}
	_, user, ok := strings.Cut(n.Recipient.SlackUserID, ":")
	if !ok || user == "" {
		return errors.New("slack: invalid recipient")
	}
	if s.token == "" {
		return errors.New("slack: bot credential unavailable")
	}
	text := n.Topic + ": " + n.Status
	if n.Link != "" {
		text += "\n" + n.Link
	}
	b := map[string]any{"channel": user, "text": text, "client_msg_id": n.DeliveryID.String(), "unfurl_links": false, "unfurl_media": false}
	if n.RequestID != nil && (n.Topic == "request.created" || n.Topic == "request.approval_reminder") {
		b["blocks"] = []any{map[string]any{"type": "section", "text": map[string]string{"type": "plain_text", "text": text}}, map[string]any{"type": "actions", "elements": []any{
			map[string]any{"type": "button", "action_id": "approve", "text": map[string]string{"type": "plain_text", "text": "Approve"}, "value": n.RequestID.String()},
			map[string]any{"type": "button", "action_id": "reject", "text": map[string]string{"type": "plain_text", "text": "Reject"}, "value": n.RequestID.String()},
		}}}
	}
	return channelhttp.Post(ctx, s.endpoint+"/chat.postMessage", s.token, "", "", b, true)
}
