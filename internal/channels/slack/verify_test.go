package slack

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type replayMemory map[string]bool

func (m replayMemory) Claim(_ context.Context, channel, digest string) (bool, error) {
	k := channel + digest
	if m[k] {
		return false, nil
	}
	m[k] = true
	return true, nil
}
func TestSlackVerify(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		name, body string
		age        time.Duration
		bad        bool
		replay     bool
		want       bool
	}{
		{name: "valid", body: "text=help", want: true}, {name: "bad signature", body: "text=help", bad: true}, {name: "stale", body: "text=help", age: 6 * time.Minute}, {name: "future", body: "text=help", age: -6 * time.Minute}, {name: "replay", body: "text=help", replay: true}, {name: "oversize", body: strings.Repeat("x", 65537)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := fmt.Sprint(now.Add(-tc.age).Unix())
			mac := hmac.New(sha256.New, []byte("test-secret"))
			mac.Write([]byte("v0:" + ts + ":" + tc.body))
			sig := fmt.Sprintf("v0=%x", mac.Sum(nil))
			if tc.bad {
				sig = "v0=bad"
			}
			v := Verifier{Secret: "test-secret", Window: 5 * time.Minute, Now: func() time.Time { return now }, Replays: replayMemory{}}
			run := func() error {
				r := httptest.NewRequest("POST", "/", strings.NewReader(tc.body))
				r.Header.Set("X-Slack-Request-Timestamp", ts)
				r.Header.Set("X-Slack-Signature", sig)
				_, err := v.Verify(httptest.NewRecorder(), r)
				return err
			}
			if tc.replay {
				if err := run(); err != nil {
					t.Fatal(err)
				}
			}
			if err := run(); (err == nil) != tc.want {
				t.Fatalf("accepted=%v want %v", err == nil, tc.want)
			}
		})
	}
}
