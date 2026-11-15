package githublink_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/arush-sal/leasegate/internal/auth/githublink"
)

func TestOAuthPKCEAndUser(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/login/oauth/access_token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			if r.Form.Get("code_verifier") != "verifier" || r.Form.Get("code") != "code" || r.Form.Get("client_secret") != "secret" {
				t.Error("missing OAuth exchange fields")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"ephemeral-token"}`))
		case "/user":
			if r.Header.Get("Authorization") != "Bearer ephemeral-token" {
				t.Error("missing bearer")
			}
			_, _ = w.Write([]byte(`{"id":42,"login":"octocat"}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer ts.Close()
	c := githublink.New("client", "secret", "https://leasegate.test/?github_link=callback", ts.URL, ts.URL, ts.Client())
	u, err := url.Parse(c.AuthorizeURL("state", "challenge"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("state") != "state" || u.Query().Get("scope") != "" {
		t.Fatal(u)
	}
	user, err := c.Complete(context.Background(), "code", "verifier")
	if err != nil || user.ID != 42 || user.Login != "octocat" || calls != 2 {
		t.Fatalf("%+v %v calls=%d", user, err, calls)
	}
}

func TestOAuthErrorsAreRedacted(t *testing.T) {
	for _, body := range []string{`{"error":"secret-token"}`, `{"access_token":"secret-token"}`, `invalid secret-token`} {
		t.Run(body, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/user" {
					w.WriteHeader(500)
				}
				_, _ = w.Write([]byte(body))
			}))
			defer ts.Close()
			c := githublink.New("id", "secret", "https://local.test", ts.URL, ts.URL, ts.Client())
			_, err := c.Complete(context.Background(), "code", "verifier")
			if err == nil || strings.Contains(err.Error(), "secret") {
				t.Fatalf("unredacted or absent error: %v", err)
			}
		})
	}
}

func TestOAuthRefusesRedirects(t *testing.T) {
	reached := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	c := githublink.New("id", "secret", "https://local.test", source.URL, source.URL, source.Client())
	if _, err := c.Complete(t.Context(), "code", "verifier"); err == nil {
		t.Fatal("redirect accepted")
	}
	if reached {
		t.Fatal("credentials followed a redirect")
	}
}
