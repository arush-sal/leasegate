// Package githublink proves a GitHub identity with a single OAuth exchange.
// The access token exists only inside Complete and never leaves this package.
package githublink

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// User is the only result exposed by an OAuth exchange.
type User struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// Linker is the API's narrow OAuth boundary. It cannot mutate provider access.
type Linker interface {
	AuthorizeURL(state, challenge string) string
	Complete(ctx context.Context, code, verifier string) (User, error)
}

// Client exchanges a code and immediately discards the resulting user token.
type Client struct {
	id, secret, redirect, auth, api string
	http                            *http.Client
}

// New constructs a client. Endpoint overrides must be validated by config.
func New(id, secret, redirect, auth, api string, hc *http.Client) *Client {
	if auth == "" {
		auth = "https://github.com"
	}
	if api == "" {
		api = "https://api.github.com"
	}
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	// Never forward credentials through a redirect, even with a supplied client.
	clone := *hc
	clone.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{id, secret, redirect, strings.TrimRight(auth, "/"), strings.TrimRight(api, "/"), &clone}
}

// AuthorizeURL requests no additional OAuth scopes.
func (c *Client) AuthorizeURL(state, challenge string) string {
	q := url.Values{"client_id": {c.id}, "redirect_uri": {c.redirect}, "state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	return c.auth + "/login/oauth/authorize?" + q.Encode()
}

var errUnavailable = errors.New("github identity verification unavailable")

// Complete returns only the immutable user id and display login. Provider error
// bodies, request errors and tokens are never propagated to callers or logs.
func (c *Client) Complete(ctx context.Context, code, verifier string) (User, error) {
	form := url.Values{"client_id": {c.id}, "client_secret": {c.secret}, "redirect_uri": {c.redirect}, "code": {code}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.auth+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return User{}, errUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := c.read(req, &token); err != nil || token.AccessToken == "" {
		return User{}, errUnavailable
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, c.api+"/user", nil)
	if err != nil {
		return User{}, errUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	var user User
	if err := c.read(req, &user); err != nil || user.ID <= 0 || strings.TrimSpace(user.Login) == "" {
		return User{}, errUnavailable
	}
	return user, nil
}

func (c *Client) read(req *http.Request, dst any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return errUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errUnavailable
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(dst); err != nil {
		return errUnavailable
	}
	return nil
}
