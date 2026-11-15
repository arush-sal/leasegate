package jira

import (
	"context"
	"errors"
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"github.com/arush-sal/leasegate/internal/notify"
	"net/url"
	"strings"
)

// Sink is part of the channels package API.
type Sink struct {
	base, user, token string
	enabled           bool
}

var _ notify.Sink = (*Sink)(nil)

// NewSink is part of the channels package API.
func NewSink(baseURL, apiUser, apiToken string, enabled bool) *Sink {
	return &Sink{strings.TrimRight(baseURL, "/"), apiUser, apiToken, enabled}
}

// Channel is part of the channels package API.
func (*Sink) Channel() string { return "jira" }

// Deliver is part of the channels package API.
func (s *Sink) Deliver(ctx context.Context, n notify.Notification) error {
	if !s.enabled || n.SourceChannel != "jira" || n.ExternalRef == "" {
		return nil
	}
	if s.token == "" || s.user == "" {
		return errors.New("jira: tracking credential unavailable")
	}
	text := n.Topic + ": " + n.Status
	if n.Link != "" {
		text += "\n" + n.Link
	}
	body := map[string]any{"body": map[string]any{"type": "doc", "version": 1, "content": []any{map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": text}}}}}}
	return channelhttp.Post(ctx, s.base+"/rest/api/3/issue/"+url.PathEscape(n.ExternalRef)+"/comment", "", s.user, s.token, body, false)
}
