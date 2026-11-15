package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

const mockKID = "test-key-1"

// mockIssuer is an in-process OIDC provider: discovery, JWKS, token endpoint.
// It enforces PKCE S256 on code exchange and records the last token request.
type mockIssuer struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	// per-test knobs
	IssClaim  string          // override iss claim ("" = real issuer)
	AudClaim  string          // override aud ("" = client id)
	Exp       time.Duration   // from now; default +5m
	SignKey   *rsa.PrivateKey // sign with a different key (bad signature)
	NonceOver *string         // override nonce claim
	Extra     map[string]any  // merged over base claims; nil value deletes

	mu       sync.Mutex
	codes    map[string]codeRec
	LastForm url.Values
}

type codeRec struct{ challenge, nonce string }

func newMockIssuer(t *testing.T) *mockIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIssuer{t: t, key: key, codes: map[string]codeRec{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                m.srv.URL,
			"authorization_endpoint":                m.srv.URL + "/auth",
			"token_endpoint":                        m.srv.URL + "/token",
			"jwks_uri":                              m.srv.URL + "/keys",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": mockKID,
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", m.token)
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIssuer) URL() string { return m.srv.URL }

// Approve simulates the user logging in at the authorize URL; returns the code.
func (m *mockIssuer) Approve(authURL string) string {
	u, err := url.Parse(authURL)
	if err != nil {
		m.t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("state") == "" || q.Get("nonce") == "" || q.Get("response_type") != "code" {
		m.t.Fatalf("authorize URL missing PKCE/state/nonce: %s", authURL)
	}
	code := "code-" + q.Get("state")
	m.mu.Lock()
	m.codes[code] = codeRec{q.Get("code_challenge"), q.Get("nonce")}
	m.mu.Unlock()
	return code
}

func (m *mockIssuer) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, 400)
		return
	}
	m.mu.Lock()
	m.LastForm = r.PostForm
	rec, ok := m.codes[r.PostForm.Get("code")]
	m.mu.Unlock()
	user, pass, basic := r.BasicAuth()
	if !ok || (r.PostForm.Get("client_secret") == "" && (!basic || user == "" || pass == "")) {
		http.Error(w, `{"error":"invalid_grant"}`, 400)
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if b64(sum[:]) != rec.challenge {
		http.Error(w, `{"error":"invalid_grant","error_description":"PKCE"}`, 400)
		return
	}
	nonce := rec.nonce
	if m.NonceOver != nil {
		nonce = *m.NonceOver
	}
	iss, aud, exp := m.srv.URL, "leasegate", 5*time.Minute
	if m.IssClaim != "" {
		iss = m.IssClaim
	}
	if m.AudClaim != "" {
		aud = m.AudClaim
	}
	if m.Exp != 0 {
		exp = m.Exp
	}
	claims := map[string]any{
		"iss": iss, "aud": aud, "sub": "dex-sub-abc", "iat": time.Now().Unix(),
		"exp": time.Now().Add(exp).Unix(), "nonce": nonce,
		"email": "alice@example.com", "email_verified": true,
		"federated_claims": map[string]any{"connector_id": "google", "user_id": "1234567890"},
	}
	for k, v := range m.Extra {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	k := m.key
	if m.SignKey != nil {
		k = m.SignKey
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "at", "token_type": "Bearer", "expires_in": 300,
		"id_token": signRS256(m.t, k, claims),
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signRS256(t *testing.T, k *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": mockKID})
	p, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(p)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64(sig)
}
