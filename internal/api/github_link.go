package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/auth/session"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers/github"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

type githubLinkView struct {
	Linked  bool       `json:"linked"`
	UserID  *int64     `json:"github_user_id"`
	Login   *string    `json:"login"`
	ProofAt *time.Time `json:"proof_at"`
}

func githubLinkStatus(ctx context.Context, q *db.Queries, p session.Principal) (githubLinkView, error) {
	m, err := q.ActiveMapping(ctx, db.ActiveMappingParams{IdentityID: p.IdentityID, Provider: "github"})
	if errors.Is(err, pgx.ErrNoRows) {
		return githubLinkView{}, nil
	}
	if err != nil {
		return githubLinkView{}, err
	}
	id, err := strconv.ParseInt(m.ProviderPrincipalID, 10, 64)
	if err != nil || id <= 0 {
		return githubLinkView{}, errors.New("invalid GitHub identity mapping")
	}
	return githubLinkView{true, &id, m.ProviderPrincipalName, m.ProofAt}, nil
}
func (s *server) getGitHubLink(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	v, err := githubLinkStatus(r.Context(), db.New(s.d.Store.Pool), p)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
	return nil
}
func linkUnavailable() error {
	return errf(http.StatusServiceUnavailable, domain.ErrCodeProviderUnavailable, "GitHub identity linking is unavailable")
}
func notConfigured(what string) error {
	return errf(http.StatusServiceUnavailable, domain.ErrCodeNotConfigured, "%s is not enabled in this deployment", what)
}
func stateHash(state string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(state))) }
func linkSecrets() (state, verifier, challenge string) {
	var a, b [32]byte
	_, _ = rand.Read(a[:])
	_, _ = rand.Read(b[:])
	state = base64.RawURLEncoding.EncodeToString(a[:])
	verifier = base64.RawURLEncoding.EncodeToString(b[:])
	hash := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hash[:])
	return
}
func (s *server) authorizeGitHubLink(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	if !s.githubLinkable() {
		return notConfigured("GitHub linking")
	}
	// This authenticated GET creates only an expiring state, never a mapping.
	if _, ok := s.limiter.allow(p.IdentityID, s.d.Now()); !ok {
		return errf(http.StatusTooManyRequests, domain.ErrCodeRateLimited, "link budget exhausted")
	}
	state, verifier, challenge := linkSecrets()
	now := s.d.Now()
	expires := now.Add(10 * time.Minute)
	err := db.New(s.d.Store.Pool).InsertGitHubLinkState(r.Context(), db.InsertGitHubLinkStateParams{StateHash: stateHash(state), IdentityID: p.IdentityID, CodeVerifier: verifier, CreatedAt: now, ExpiresAt: expires})
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"authorize_url": s.d.GitHubLink.AuthorizeURL(state, challenge), "expires_at": expires})
	return nil
}
func (s *server) completeGitHubLink(w http.ResponseWriter, r *http.Request, p session.Principal) error {
	var b struct {
		Code  string `json:"code"`
		State string `json:"state"`
	}
	raw, err := decode(r, &b)
	if err != nil {
		return err
	}
	if blank(b.Code) || blank(b.State) || len(b.Code) > 512 || len(b.State) > 512 {
		return badf("code and state required (1-512 characters)")
	}
	if !s.githubLinkable() {
		return notConfigured("GitHub linking")
	}
	ctx := r.Context()
	o := newOp(r, p, "identity.github_link", raw)
	if done, err := s.replay(ctx, w, o); done || err != nil {
		return err
	}
	// Consume outside the mapping transaction: failed exchanges also consume the
	// state, preventing replay. A different caller cannot consume its owner's state.
	verifier, err := db.New(s.d.Store.Pool).ConsumeGitHubLinkState(ctx, db.ConsumeGitHubLinkStateParams{StateHash: stateHash(b.State), IdentityID: p.IdentityID, Now: s.d.Now()})
	if errors.Is(err, pgx.ErrNoRows) {
		return badf("expired or unknown GitHub link state")
	}
	if err != nil {
		return err
	}
	user, err := s.d.GitHubLink.Complete(ctx, b.Code, verifier)
	if err != nil {
		return linkUnavailable()
	}
	if user.ID <= 0 || blank(user.Login) {
		return linkUnavailable()
	}
	return s.commit(ctx, w, o, func(ctx context.Context, _ pgx.Tx, q *db.Queries) (accepted, error) {
		if _, err := q.LockIdentity(ctx, p.IdentityID); err != nil {
			return accepted{}, err
		}
		now := s.d.Now()
		m, err := q.InsertActiveMapping(ctx, db.InsertActiveMappingParams{IdentityID: p.IdentityID, Provider: "github", PrincipalID: strconv.FormatInt(user.ID, 10), PrincipalName: &user.Login, VerificationMethod: github.VerificationOAuth, ProofAt: &now})
		if errors.Is(err, pgx.ErrNoRows) {
			m, err = q.RefreshGitHubLink(ctx, db.RefreshGitHubLinkParams{IdentityID: p.IdentityID, PrincipalID: strconv.FormatInt(user.ID, 10), Login: &user.Login, ProofAt: &now})
			if errors.Is(err, pgx.ErrNoRows) {
				return accepted{}, conflictf("GitHub user or identity is already linked")
			}
		}
		if err != nil {
			return accepted{}, err
		}
		e := s.event(o, p, domain.ActorUser, "identity", p.IdentityID, "identity.github_linked")
		e.After = map[string]any{"mapping_id": m.ID, "github_user_id": user.ID, "login": user.Login, "verification_method": github.VerificationOAuth}
		if _, err := audit.Append(ctx, q, e); err != nil {
			return accepted{}, err
		}
		return accepted{Status: "active", EntityID: &m.ID}, nil
	})
}
