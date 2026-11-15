// Package slack verifies Slack requests and delivers Slack notifications.
package slack

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
)

// Replays is part of the channels package API.
type Replays interface {
	Claim(context.Context, string, string) (bool, error)
}

// Verifier is part of the channels package API.
type Verifier struct {
	Secret  string
	Window  time.Duration
	Now     func() time.Time
	Replays Replays
}

// Verify is part of the channels package API.
func (v Verifier) Verify(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	b, err := channelhttp.Body(w, r)
	if err != nil {
		return nil, err
	}
	ts := r.Header.Get("X-Slack-Request-Timestamp")
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || v.Secret == "" {
		return nil, channelhttp.ErrUnauthorized
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	window := v.Window
	if window <= 0 {
		window = 5 * time.Minute
	}
	at := time.Unix(sec, 0)
	if at.Before(now.Add(-window)) || at.After(now.Add(window)) {
		return nil, channelhttp.ErrUnauthorized
	}
	expected := "v0=" + channelhttp.MAC(v.Secret, "v0:"+ts+":"+string(b))
	if !channelhttp.Equal(expected, r.Header.Get("X-Slack-Signature")) || v.Replays == nil {
		return nil, channelhttp.ErrUnauthorized
	}
	ok, err := v.Replays.Claim(r.Context(), "slack", channelhttp.Digest([]byte(expected)))
	if err != nil || !ok {
		return nil, channelhttp.ErrUnauthorized
	}
	return b, nil
}
