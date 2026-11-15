// Package channelhttp contains bounded, redacted HTTP primitives for channels.
package channelhttp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

// MaxBody is part of the channels package API.
const MaxBody = 64 << 10

// ErrUnauthorized is part of the channels package API.
var ErrUnauthorized = errors.New("channel: not authorized")

// Replays is part of the channels package API.
type Replays interface {
	Claim(context.Context, string, string) (bool, error)
}

// Body is part of the channels package API.
func Body(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, ErrUnauthorized
	}
	return b, nil
}

// MAC is part of the channels package API.
func MAC(secret, message string) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(message))
	return hex.EncodeToString(h.Sum(nil))
}

// Equal is part of the channels package API.
func Equal(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

// Digest is part of the channels package API.
func Digest(b []byte) string    { return hex.EncodeToString(sha256Sum(b)) }
func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// Unauthorized is part of the channels package API.
func Unauthorized(w http.ResponseWriter) {
	JSON(w, 401, map[string]string{"code": "NOT_AUTHORIZED", "message": "not authorized"})
}

// JSON is part of the channels package API.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Post never returns upstream bodies, headers, URLs or credentials in errors.
func Post(ctx context.Context, endpoint, token, user, password string, v any, slack bool) error {
	b, err := json.Marshal(v)
	if err != nil {
		return errors.New("channel: encode failed")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(b))
	if err != nil {
		return errors.New("channel: invalid endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	c := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		return errors.New("channel: delivery failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errors.New("channel: delivery refused")
	}
	if slack {
		var out struct {
			OK bool `json:"ok"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, MaxBody)).Decode(&out) != nil || !out.OK {
			return errors.New("channel: delivery refused")
		}
	}
	return nil
}
