// Package googledir verifies Google group membership with the Admin SDK
// Directory API members.hasMember, using a service account with domain-wide
// delegation (impersonating Directory.AdminSubject) and the narrow scope
// admin.directory.group.member.readonly. It implements authpolicy.GroupVerifier.
package googledir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"

	"github.com/arush-sal/leasegate/internal/config"
)

// Scope is the only scope requested.
const Scope = "https://www.googleapis.com/auth/admin.directory.group.member.readonly"

const defaultBase = "https://admin.googleapis.com"

// Verifier answers membership questions against the Directory API.
type Verifier struct {
	hc   *http.Client // authorized (bearer) client
	base string
}

// New builds a Verifier from cfg.Directory. hc is the transport for both the
// token endpoint and the API (nil: a client with a 10s timeout).
func New(cfg config.Config, hc *http.Client) (*Verifier, error) {
	d := cfg.Directory
	if d.ServiceAccountFile == "" || d.AdminSubject == "" {
		return nil, errors.New("googledir: service account file and admin subject are required")
	}
	raw, err := os.ReadFile(d.ServiceAccountFile)
	if err != nil {
		return nil, fmt.Errorf("googledir: read service account: %w", err)
	}
	// x/oauth2/google would pull in an extra module; the key file is three fields.
	var sa struct {
		ClientEmail  string `json:"client_email"`
		PrivateKey   string `json:"private_key"`
		PrivateKeyID string `json:"private_key_id"`
		TokenURI     string `json:"token_uri"`
	}
	if err := json.Unmarshal(raw, &sa); err != nil || sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, errors.New("googledir: service account file is not a valid key file")
	}
	if sa.TokenURI == "" {
		sa.TokenURI = "https://oauth2.googleapis.com/token" //nolint:gosec // G101: Google's public OAuth token endpoint, not a credential
	}
	jc := &jwt.Config{Email: sa.ClientEmail, PrivateKey: []byte(sa.PrivateKey), PrivateKeyID: sa.PrivateKeyID,
		Subject: d.AdminSubject, Scopes: []string{Scope}, TokenURL: sa.TokenURI}
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	base := strings.TrimRight(d.BaseURL, "/")
	if base == "" {
		base = defaultBase
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, hc)
	return &Verifier{hc: jc.Client(ctx), base: base}, nil
}

// IsMember reports whether email is a member of group (a "group:" prefix is
// accepted). Every non-200 answer, 403 and 404 included, is an error: callers
// treat errors as "not a member" and never as a stale yes.
func (v *Verifier) IsMember(ctx context.Context, group, email string) (bool, error) {
	group = strings.TrimPrefix(group, "group:")
	if group == "" || email == "" {
		return false, errors.New("googledir: group and member are required")
	}
	u := v.base + "/admin/directory/v1/groups/" + url.PathEscape(group) + "/hasMember/" + url.PathEscape(email)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, fmt.Errorf("googledir: request: %w", err)
	}
	resp, err := v.hc.Do(req)
	if err != nil {
		return false, fmt.Errorf("googledir: hasMember: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("googledir: hasMember %s: status %d", group, resp.StatusCode)
	}
	var out struct {
		IsMember *bool `json:"isMember"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.IsMember == nil {
		return false, errors.New("googledir: malformed hasMember response")
	}
	return *out.IsMember, nil
}
