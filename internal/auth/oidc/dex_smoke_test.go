//go:build dexsmoke

package oidc

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"
)

// Run against a local Dex: see docs/adr/0005-dex-google-identity.md.
//
//	go test -tags dexsmoke -run TestDexSmoke ./internal/auth/oidc
func TestDexSmoke(t *testing.T) {
	issuer := os.Getenv("DEX_ISSUER")
	if issuer == "" {
		issuer = "http://127.0.0.1:5556/dex"
	}
	const redirect = "http://127.0.0.1:8080/auth/callback"
	ctx := context.Background()
	c, err := New(ctx, Config{Issuer: issuer, ClientID: "leasegate", ClientSecret: "dev-only-not-a-secret", RedirectURL: redirect})
	if err != nil {
		t.Fatal(err)
	}
	ar, _ := c.AuthStart()

	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), redirect) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := hc.Get(ar.URL)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	loginURL := resp.Request.URL.String()
	resp, err = hc.PostForm(loginURL, url.Values{"login": {"alice@example.com"}, "password": {"password"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := resp.Location()
	if err != nil || !strings.HasPrefix(loc.String(), redirect) {
		t.Fatalf("expected redirect to callback, status=%d loc=%v err=%v", resp.StatusCode, loc, err)
	}
	id, err := c.Complete(ctx, ar, loc.Query().Get("state"), loc.Query().Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("identity: %+v", *id)
	if id.Email != "alice@example.com" || id.Subject == "" || id.Connector != "local" || id.UpstreamSubject == "" {
		t.Fatalf("unexpected identity %+v", *id)
	}
}
