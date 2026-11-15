package googledir

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
)

type fake struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	claims map[string]any // last JWT claims
	tokens int
	status int // API status; 0 = 200
	member bool
	gotRaw string // RawPath of last API call
	gotURI string
}

func newFake(t *testing.T) (*fake, config.Config) {
	t.Helper()
	f := &fake{t: t, member: true}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		parts := strings.Split(r.Form.Get("assertion"), ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		f.mu.Lock()
		f.claims = map[string]any{}
		_ = json.Unmarshal(raw, &f.claims)
		f.tokens++
		f.mu.Unlock()
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			http.Error(w, "bad grant", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-1", "token_type": "Bearer", "expires_in": 3600})
	})
	mux.HandleFunc("GET /admin/directory/v1/groups/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.gotRaw, f.gotURI = r.URL.EscapedPath(), r.URL.Path
		st, mem := f.status, f.member
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			http.Error(w, "no auth", http.StatusUnauthorized)
			return
		}
		if st != 0 {
			http.Error(w, `{"error":{"message":"nope"}}`, st)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"isMember": mem})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pk := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))})
	sa, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "sa@proj.iam.gserviceaccount.com",
		"private_key": string(pk), "private_key_id": "k1", "token_uri": f.srv.URL + "/token"})
	file := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(file, sa, 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.Directory.ServiceAccountFile, cfg.Directory.AdminSubject, cfg.Directory.BaseURL = file, "groups-reader@example.com", f.srv.URL
	return f, cfg
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestIsMember(t *testing.T) {
	f, cfg := newFake(t)
	v, err := New(cfg, f.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.IsMember(context.Background(), "eng@example.com", "alice@example.com")
	if err != nil || !got {
		t.Fatalf("member: %v %v", got, err)
	}
	f.member = false
	if got, err := v.IsMember(context.Background(), "eng@example.com", "alice@example.com"); err != nil || got {
		t.Fatalf("non-member: %v %v", got, err)
	}
	if f.gotURI != "/admin/directory/v1/groups/eng@example.com/hasMember/alice@example.com" {
		t.Errorf("path %q", f.gotURI)
	}
	// the token is cached across calls
	if f.tokens != 1 {
		t.Errorf("token fetched %d times", f.tokens)
	}
}

func TestJWTSubjectAndScope(t *testing.T) {
	f, cfg := newFake(t)
	v, _ := New(cfg, f.srv.Client())
	if _, err := v.IsMember(context.Background(), "g@example.com", "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if f.claims["sub"] != "groups-reader@example.com" || f.claims["scope"] != Scope ||
		f.claims["iss"] != "sa@proj.iam.gserviceaccount.com" || f.claims["aud"] != f.srv.URL+"/token" {
		t.Errorf("claims = %v", f.claims)
	}
	if Scope != "https://www.googleapis.com/auth/admin.directory.group.member.readonly" {
		t.Errorf("scope %q", Scope)
	}
}

func TestErrorsFailClosed(t *testing.T) {
	for _, st := range []int{401, 403, 404, 429, 500, 503} {
		f, cfg := newFake(t)
		f.status = st
		v, _ := New(cfg, f.srv.Client())
		if got, err := v.IsMember(context.Background(), "g@example.com", "a@example.com"); err == nil || got {
			t.Errorf("status %d: got=%v err=%v, want error and false", st, got, err)
		}
	}
}

func TestPathEscaping(t *testing.T) {
	f, cfg := newFake(t)
	v, _ := New(cfg, f.srv.Client())
	if _, err := v.IsMember(context.Background(), "a/b?x=1@example.com", "e/../v?il@example.com"); err != nil {
		t.Fatal(err)
	}
	if want := "/admin/directory/v1/groups/a%2Fb%3Fx=1@example.com/hasMember/e%2F..%2Fv%3Fil@example.com"; f.gotRaw != want {
		t.Errorf("escaped path %q, want %q", f.gotRaw, want)
	}
}

func TestGroupPrefixStripped(t *testing.T) {
	f, cfg := newFake(t)
	v, _ := New(cfg, f.srv.Client())
	if _, err := v.IsMember(context.Background(), "group:eng@example.com", "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.gotURI, "/groups/eng@example.com/") {
		t.Errorf("path %q", f.gotURI)
	}
}

func TestEmptyInputsRejectedWithoutCall(t *testing.T) {
	f, cfg := newFake(t)
	v, _ := New(cfg, f.srv.Client())
	for _, c := range [][2]string{{"", "a@example.com"}, {"g@example.com", ""}} {
		if got, err := v.IsMember(context.Background(), c[0], c[1]); err == nil || got {
			t.Errorf("%v: %v %v", c, got, err)
		}
	}
	if f.tokens != 0 {
		t.Error("network used for empty input")
	}
}

func TestNewValidates(t *testing.T) {
	_, cfg := newFake(t)
	bad := cfg
	bad.Directory.AdminSubject = ""
	if _, err := New(bad, nil); err == nil {
		t.Error("missing admin subject accepted")
	}
	bad = cfg
	bad.Directory.ServiceAccountFile = filepath.Join(t.TempDir(), "missing.json")
	if _, err := New(bad, nil); err == nil {
		t.Error("missing SA file accepted")
	}
	bad = cfg
	bad.Directory.ServiceAccountFile = ""
	if _, err := New(bad, nil); err == nil {
		t.Error("empty SA file path accepted")
	}
}
