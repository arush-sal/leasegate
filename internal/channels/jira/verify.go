// Package jira authenticates intake and optionally posts status comments.
package jira

import (
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"net/http"
)

// Verifier is part of the channels package API.
type Verifier struct {
	Secret  string
	Replays channelhttp.Replays
}

// Verify is part of the channels package API.
func (v Verifier) Verify(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	b, err := channelhttp.Body(w, r)
	if err != nil {
		return nil, err
	}
	id := r.Header.Get("X-Atlassian-Webhook-Identifier")
	if v.Secret == "" || id == "" || len(id) > 200 || v.Replays == nil || !channelhttp.Equal("sha256="+channelhttp.MAC(v.Secret, string(b)), r.Header.Get("X-Hub-Signature")) {
		return nil, channelhttp.ErrUnauthorized
	}
	ok, err := v.Replays.Claim(r.Context(), "jira", channelhttp.Digest([]byte(id)))
	if err != nil || !ok {
		return nil, channelhttp.ErrUnauthorized
	}
	return b, nil
}
