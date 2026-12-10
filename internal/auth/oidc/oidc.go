// Package oidc is LeaseGate's confidential OIDC client: Dex, or Google
// directly (LEASEGATE_OIDC_MODE=google, where sub is Google's immutable
// account id and there are no federated claims).
//
// Flow: AuthStart (state, nonce, PKCE S256) -> browser -> Complete (code
// exchange with code_verifier, then ID token verification). The caller keeps
// the AuthRequest in a server-side session between the two calls.
//
// Subject stability (ID-003): with Dex, "sub" is Dex-encoded (a base64url
// protobuf of connector id + upstream user id), NOT Google's raw sub. It is
// stable only while the Dex connector id stays the same. Renaming the connector
// id changes every user's sub. LeaseGate therefore stores (issuer, sub) as the
// immutable identity key and also records federated_claims.{connector_id,user_id}
// (the upstream Google sub) so a connector rename can be remapped reviewably.
package oidc

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Failure classes of Complete. Wrapped causes can carry upstream response
// bodies (oauth2.RetrieveError), so logs record only Class(err).
var (
	ErrAuthRequest   = errors.New("oidc: incomplete auth request")
	ErrStateMismatch = errors.New("oidc: state mismatch")
	ErrCodeExchange  = errors.New("oidc: code exchange")
	ErrIDToken       = errors.New("oidc: id_token rejected")
	ErrNonceMismatch = errors.New("oidc: nonce mismatch")
	ErrClaims        = errors.New("oidc: claims rejected")
)

// Class is the fixed failure class of a Complete error, safe to log.
func Class(err error) string {
	for _, c := range []error{ErrAuthRequest, ErrStateMismatch, ErrCodeExchange, ErrIDToken, ErrNonceMismatch, ErrClaims} {
		if errors.Is(err, c) {
			return c.Error()
		}
	}
	return "oidc: unclassified"
}

// Config configures the OIDC client for a single issuer.
type Config struct {
	Issuer       string // must match the provider's discovery "issuer" exactly
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string // "openid" is always included; default adds email, profile, federated:id
	// HostedDomainHint is sent as Google's "hd" authorize parameter to narrow
	// the account chooser. UI hint only: the hd claim in the token is what
	// policy checks.
	HostedDomainHint string
}

// GoogleScopes are the scopes for direct Google login (LEASEGATE_OIDC_MODE=google);
// federated:id is Dex-only.
var GoogleScopes = []string{"email", "profile"}

// Client starts authorization-code flows and verifies ID tokens for one issuer.
type Client struct {
	issuer   string
	hdHint   string
	oauth    oauth2.Config
	verifier *gooidc.IDTokenVerifier
}

// AuthRequest is per-login state; store it server-side, never in the browser.
type AuthRequest struct {
	URL      string
	State    string
	Nonce    string
	Verifier string // PKCE code_verifier
}

// Identity is the trusted result of a verified login. It deliberately has no
// groups: group membership is never taken from the token (see package policy).
type Identity struct {
	Subject         string // iss-scoped: Dex-encoded in dex mode, Google's immutable sub in google mode
	Email           string
	HostedDomain    string // Google "hd" if the issuer forwards it; "" otherwise
	Connector       string // federated_claims.connector_id; policy pins it (needs scope federated:id); "" in google mode
	UpstreamSubject string // federated_claims.user_id
}

// New performs OIDC discovery against cfg.Issuer and returns a ready Client.
func New(ctx context.Context, cfg Config) (*Client, error) {
	p, err := gooidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"email", "profile", "federated:id"} // Dex emits federated_claims only with federated:id
	}
	return &Client{
		issuer: cfg.Issuer,
		hdHint: cfg.HostedDomainHint,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Endpoint: p.Endpoint(), Scopes: append([]string{gooidc.ScopeOpenID}, scopes...),
		},
		// go-oidc checks signature (JWKS), iss, aud, exp.
		verifier: p.Verifier(&gooidc.Config{ClientID: cfg.ClientID}),
	}, nil
}

// Issuer is the configured issuer; with a subject it is the immutable identity key.
func (c *Client) Issuer() string { return c.issuer }

// AuthStart generates fresh state, nonce and PKCE verifier and returns the
// authorization request to redirect the user to.
func (c *Client) AuthStart() (AuthRequest, error) {
	state, nonce := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	if state == "" || nonce == "" {
		return AuthRequest{}, errors.New("rand failure")
	}
	v := oauth2.GenerateVerifier()
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(v), oauth2.SetAuthURLParam("nonce", nonce)}
	if c.hdHint != "" {
		opts = append(opts, oauth2.SetAuthURLParam("hd", c.hdHint))
	}
	return AuthRequest{
		URL:   c.oauth.AuthCodeURL(state, opts...),
		State: state, Nonce: nonce, Verifier: v,
	}, nil
}

// Complete exchanges the code and returns a verified Identity. An AuthRequest
// with any empty State, Nonce or Verifier is rejected before any network call,
// so a missing session can never reduce the checks to "" == "".
func (c *Client) Complete(ctx context.Context, ar AuthRequest, gotState, code string) (*Identity, error) {
	if ar.State == "" || ar.Nonce == "" || ar.Verifier == "" {
		return nil, ErrAuthRequest
	}
	if subtle.ConstantTimeCompare([]byte(ar.State), []byte(gotState)) != 1 {
		return nil, ErrStateMismatch
	}
	tok, err := c.oauth.Exchange(ctx, code, oauth2.VerifierOption(ar.Verifier))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCodeExchange, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, fmt.Errorf("%w: no id_token in token response", ErrIDToken)
	}
	idt, err := c.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: verify: %w", ErrIDToken, err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(ar.Nonce)) != 1 {
		return nil, ErrNonceMismatch
	}
	var cl struct {
		Email         string `json:"email"`
		EmailVerified *bool  `json:"email_verified"`
		HD            string `json:"hd"`
		Federated     struct {
			ConnectorID string `json:"connector_id"`
			UserID      string `json:"user_id"`
		} `json:"federated_claims"`
	}
	if err := idt.Claims(&cl); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrClaims, err)
	}
	switch {
	case idt.Subject == "":
		return nil, fmt.Errorf("%w: missing sub", ErrClaims)
	case cl.Email == "":
		return nil, fmt.Errorf("%w: missing email", ErrClaims)
	case cl.EmailVerified == nil || !*cl.EmailVerified:
		return nil, fmt.Errorf("%w: email_verified missing or false", ErrClaims)
	}
	return &Identity{
		Subject: idt.Subject, Email: cl.Email, HostedDomain: cl.HD,
		Connector: cl.Federated.ConnectorID, UpstreamSubject: cl.Federated.UserID,
	}, nil
}
