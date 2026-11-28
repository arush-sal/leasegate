// Package ghfake is an in-memory GitHub REST API on an httptest server for
// the github adapter's tests (never api.github.com). It implements only the
// endpoints the adapter's Client calls, with GitHub's documented semantics
// where they matter for safety: the collaborator PUT is an upsert (204 for a
// direct collaborator or an org member, 201 + invitation otherwise), a team
// membership PUT for a non-member sends an org invitation (counted in
// OrgInvitesSent; the adapter must never cause one), installation tokens see
// only their own org (404 elsewhere, as GitHub hides inaccessible objects),
// and any route it does not implement answers 501 and is recorded.
package ghfake

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// AppID is the fake App's id.
const AppID = 4242

// State is the fake's world. Ids are GitHub database ids.
type State struct {
	Installs map[int64]int64 // installation id -> org id
	Orgs     map[int64]*Org
	Users    map[int64]string // user id -> login
	Repos    map[int64]*Repo
	Teams    map[int64]*Team

	Writes         []string // "METHOD path" of every mutating request (not App token minting)
	Unexpected     []string // requests to routes the fake does not implement
	OrgInvitesSent int      // team membership PUTs on non-members (GitHub would invite them to the org)
	// Deny answers status for "METHOD /path" exactly (org policy, GH-020/021).
	Deny map[string]int
	// Fail answers status once for the next "METHOD /path" (then clears).
	Fail map[string]int

	next   int64
	tokens map[string]int64 // installation token -> installation id
}

// Org is an organization; Members maps user id -> "active" | "pending".
type Org struct {
	ID      int64
	Login   string
	Members map[int64]string
}

// Repo is a repository with its direct collaborators (user id -> role) and
// open invitations.
type Repo struct {
	ID, Org     int64
	Name        string
	Topics      []string
	Props       map[string]string
	Collabs     map[int64]string
	Invitations map[int64]*Invitation
}

// Invitation is an open repository invitation.
type Invitation struct {
	ID, User   int64
	Permission string
}

// Team is a team; Members maps user id -> role; Repos maps repo id -> permission.
type Team struct {
	ID, Org, Parent     int64
	Slug, Description   string
	Privacy             string
	Members             map[int64]string
	Repos               map[int64]string
	Synced, ExternalGrp bool
}

// Fake is the server.
type Fake struct {
	URL string
	Key *rsa.PrivateKey

	mu sync.Mutex
	s  State
}

// New starts a fake with a fresh App key; the server stops on t cleanup.
func New(t testing.TB) *Fake {
	t.Helper()
	f, stop, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return f
}

// Start serves a fake with a fresh App key on a loopback port (dev fakes);
// stop closes the server. Ids are deterministic for the same Add* sequence.
func Start() (f *Fake, stop func(), err error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	f = &Fake{Key: k, s: State{Installs: map[int64]int64{}, Orgs: map[int64]*Org{}, Users: map[int64]string{},
		Repos: map[int64]*Repo{}, Teams: map[int64]*Team{}, Deny: map[string]int{}, Fail: map[string]int{},
		tokens: map[string]int64{}, next: 1000}}
	srv := httptest.NewServer(f.routes())
	f.URL = srv.URL
	return f, srv.Close, nil
}

// Mutate runs fn on the state under the lock (out-of-band changes).
func (f *Fake) Mutate(fn func(*State)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.s)
}

func (s *State) id() int64 { s.next++; return s.next }

// AddOrg adds an org, installs the App on it and returns (org, installation).
func (f *Fake) AddOrg(login string) (org, inst int64) {
	f.Mutate(func(s *State) {
		org, inst = s.id(), s.id()
		s.Orgs[org] = &Org{ID: org, Login: login, Members: map[int64]string{}}
		s.Installs[inst] = org
	})
	return org, inst
}

// AddUser adds a user; member orgs get it as an active member.
func (f *Fake) AddUser(login string, memberOf ...int64) (user int64) {
	f.Mutate(func(s *State) {
		user = s.id()
		s.Users[user] = login
		for _, o := range memberOf {
			s.Orgs[o].Members[user] = "active"
		}
	})
	return user
}

// AddRepo adds a repository to org.
func (f *Fake) AddRepo(org int64, name string, topics []string, props map[string]string) (repo int64) {
	f.Mutate(func(s *State) {
		repo = s.id()
		s.Repos[repo] = &Repo{ID: repo, Org: org, Name: name, Topics: topics, Props: maps.Clone(props),
			Collabs: map[int64]string{}, Invitations: map[int64]*Invitation{}}
		if s.Repos[repo].Props == nil {
			s.Repos[repo].Props = map[string]string{}
		}
	})
	return repo
}

// AddTeam adds a team (parent 0: root).
func (f *Fake) AddTeam(org int64, slug string, parent int64) (team int64) {
	f.Mutate(func(s *State) {
		team = s.id()
		s.Teams[team] = &Team{ID: team, Org: org, Parent: parent, Slug: slug, Privacy: "closed",
			Members: map[int64]string{}, Repos: map[int64]string{}}
	})
	return team
}

// Invite issues an invitation out of band and returns its id.
func (f *Fake) Invite(repo, user int64, perm string) (inv int64) {
	f.Mutate(func(s *State) {
		inv = s.id()
		s.Repos[repo].Invitations[inv] = &Invitation{ID: inv, User: user, Permission: perm}
	})
	return inv
}

// Accept accepts user's open invitation on repo (as the invitee would).
func (f *Fake) Accept(repo, user int64) bool {
	ok := false
	f.Mutate(func(s *State) {
		r := s.Repos[repo]
		for id, i := range r.Invitations {
			if i.User == user {
				r.Collabs[user] = i.Permission
				delete(r.Invitations, id)
				ok = true
			}
		}
	})
	return ok
}

// Snapshot returns a deep-enough copy of the state for assertions.
func (f *Fake) Snapshot() State {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := json.Marshal(f.s, json.Deterministic(true))
	var s State
	_ = json.Unmarshal(b, &s)
	return s
}

// WritesCount is the number of mutating requests so far.
func (f *Fake) WritesCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.s.Writes)
}

// ---- HTTP ----

type handler func(s *State, org int64, r *http.Request) (int, any)

// grant is the auth context: app JWT (org -1) or an installation's org.
func (f *Fake) auth(r *http.Request, app bool) (int64, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return 0, false
	}
	if app {
		return -1, f.verifyJWT(tok)
	}
	inst, ok := f.s.tokens[tok]
	if !ok {
		return 0, false
	}
	org, ok := f.s.Installs[inst]
	return org, ok
}

func (f *Fake) verifyJWT(tok string) bool {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if rsa.VerifyPKCS1v15(&f.Key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		return false
	}
	var c struct {
		Iss string `json:"iss"`
		Exp int64  `json:"exp"`
	}
	return json.Unmarshal(raw, &c) == nil && c.Iss == strconv.Itoa(AppID) && c.Exp > time.Now().Unix()
}

func (f *Fake) routes() http.Handler {
	mux := http.NewServeMux()
	reg := func(pattern string, app bool, h handler) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			key := r.Method + " " + r.URL.Path
			if r.Method != http.MethodGet && !app {
				f.s.Writes = append(f.s.Writes, key)
			}
			org, ok := f.auth(r, app)
			if !ok {
				write(w, http.StatusUnauthorized, msg("Bad credentials"))
				return
			}
			if st := f.s.Fail[key]; st != 0 {
				delete(f.s.Fail, key)
				write(w, st, msg("injected failure"))
				return
			}
			if st := f.s.Deny[key]; st != 0 {
				write(w, st, msg("denied by organization policy"))
				return
			}
			st, body := h(&f.s, org, r)
			write(w, st, body)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.s.Unexpected = append(f.s.Unexpected, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		write(w, http.StatusNotImplemented, msg("ghfake: not implemented"))
	})

	reg("GET /app/installations", true, func(s *State, _ int64, _ *http.Request) (int, any) {
		var out []any
		for _, inst := range slices.Sorted(maps.Keys(s.Installs)) {
			o := s.Orgs[s.Installs[inst]]
			out = append(out, map[string]any{"id": inst, "target_type": "Organization",
				"account": map[string]any{"id": o.ID, "login": o.Login, "type": "Organization"}})
		}
		return 200, out
	})
	reg("POST /app/installations/{id}/access_tokens", true, func(s *State, _ int64, r *http.Request) (int, any) {
		inst, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if _, ok := s.Installs[inst]; !ok {
			return 404, msg("Not Found")
		}
		tok := fmt.Sprintf("ghs_fake_%d_%d", inst, s.id())
		s.tokens[tok] = inst
		return 201, map[string]any{"token": tok, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	})
	reg("GET /organizations/{org}", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByID(org, r.PathValue("org"))
		if o == nil {
			return 404, msg("Not Found")
		}
		return 200, map[string]any{"id": o.ID, "login": o.Login, "node_id": node("O", o.ID)}
	})
	reg("GET /repositories/{id}", false, func(s *State, org int64, r *http.Request) (int, any) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		rp := s.Repos[id]
		if rp == nil || rp.Org != org {
			return 404, msg("Not Found")
		}
		return 200, s.repoJSON(rp, "")
	})
	reg("GET /user/{id}", false, func(s *State, _ int64, r *http.Request) (int, any) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		l, ok := s.Users[id]
		if !ok {
			return 404, msg("Not Found")
		}
		return 200, map[string]any{"id": id, "login": l}
	})
	reg("GET /orgs/{org}/repos", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByLogin(org, r.PathValue("org"))
		if o == nil {
			return 404, msg("Not Found")
		}
		out := []any{}
		for _, id := range slices.Sorted(maps.Keys(s.Repos)) {
			if s.Repos[id].Org == o.ID {
				out = append(out, s.repoJSON(s.Repos[id], ""))
			}
		}
		return 200, out
	})
	reg("GET /orgs/{org}/properties/values", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByLogin(org, r.PathValue("org"))
		if o == nil {
			return 404, msg("Not Found")
		}
		out := []any{}
		for _, id := range slices.Sorted(maps.Keys(s.Repos)) {
			if rp := s.Repos[id]; rp.Org == o.ID {
				out = append(out, map[string]any{"repository_id": id, "repository_name": rp.Name, "properties": props(rp)})
			}
		}
		return 200, out
	})
	reg("GET /repos/{owner}/{repo}/properties/values", false, func(s *State, org int64, r *http.Request) (int, any) {
		rp := s.repoByName(org, r.PathValue("owner"), r.PathValue("repo"))
		if rp == nil {
			return 404, msg("Not Found")
		}
		return 200, props(rp)
	})
	reg("GET /orgs/{org}/members", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByLogin(org, r.PathValue("org"))
		if o == nil {
			return 404, msg("Not Found")
		}
		out := []any{}
		for _, u := range slices.Sorted(maps.Keys(o.Members)) {
			if o.Members[u] == "active" {
				out = append(out, s.userJSON(u, ""))
			}
		}
		return 200, out
	})
	reg("GET /orgs/{org}/memberships/{user}", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByLogin(org, r.PathValue("org"))
		u, ok := s.userByLogin(r.PathValue("user"))
		if o == nil || !ok || o.Members[u] == "" {
			return 404, msg("Not Found")
		}
		return 200, map[string]any{"state": o.Members[u], "role": "member", "user": s.userJSON(u, "")}
	})
	reg("GET /repos/{owner}/{repo}/collaborators", false, func(s *State, org int64, r *http.Request) (int, any) {
		rp := s.repoByName(org, r.PathValue("owner"), r.PathValue("repo"))
		if rp == nil {
			return 404, msg("Not Found")
		}
		if r.URL.Query().Get("affiliation") != "direct" {
			return 422, msg("ghfake: only affiliation=direct is modelled")
		}
		out := []any{}
		for _, u := range slices.Sorted(maps.Keys(rp.Collabs)) {
			out = append(out, s.userJSON(u, rp.Collabs[u]))
		}
		return 200, out
	})
	reg("PUT /repos/{owner}/{repo}/collaborators/{user}", false, func(s *State, org int64, r *http.Request) (int, any) {
		rp := s.repoByName(org, r.PathValue("owner"), r.PathValue("repo"))
		u, ok := s.userByLogin(r.PathValue("user"))
		if rp == nil || !ok {
			return 404, msg("Not Found")
		}
		var body struct {
			Permission string `json:"permission"`
		}
		if err := json.UnmarshalRead(r.Body, &body); err != nil {
			return 400, msg("bad body")
		}
		perm := map[string]string{"pull": "read", "push": "write", "triage": "triage", "maintain": "maintain", "admin": "admin",
			"": "write"}[body.Permission]
		if perm == "" {
			return 422, msg("invalid permission")
		}
		if _, ok := rp.Collabs[u]; ok || s.Orgs[rp.Org].Members[u] == "active" {
			rp.Collabs[u] = perm // GitHub upserts: an existing collaborator's role is changed
			return 204, nil
		}
		for _, i := range rp.Invitations {
			if i.User == u {
				i.Permission = perm
				return 201, s.invitationJSON(rp, i)
			}
		}
		i := &Invitation{ID: s.id(), User: u, Permission: perm}
		rp.Invitations[i.ID] = i
		return 201, s.invitationJSON(rp, i)
	})
	reg("DELETE /repos/{owner}/{repo}/collaborators/{user}", false, func(s *State, org int64, r *http.Request) (int, any) {
		rp := s.repoByName(org, r.PathValue("owner"), r.PathValue("repo"))
		u, ok := s.userByLogin(r.PathValue("user"))
		if rp == nil || !ok {
			return 404, msg("Not Found")
		}
		delete(rp.Collabs, u)
		return 204, nil
	})
	reg("GET /repos/{owner}/{repo}/invitations", false, func(s *State, org int64, r *http.Request) (int, any) {
		rp := s.repoByName(org, r.PathValue("owner"), r.PathValue("repo"))
		if rp == nil {
			return 404, msg("Not Found")
		}
		out := []any{}
		for _, id := range slices.Sorted(maps.Keys(rp.Invitations)) {
			out = append(out, s.invitationJSON(rp, rp.Invitations[id]))
		}
		return 200, out
	})
	reg("DELETE /repos/{owner}/{repo}/invitations/{id}", false, func(s *State, org int64, r *http.Request) (int, any) {
		rp := s.repoByName(org, r.PathValue("owner"), r.PathValue("repo"))
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if rp == nil || rp.Invitations[id] == nil {
			return 404, msg("Not Found")
		}
		delete(rp.Invitations, id)
		return 204, nil
	})
	reg("GET /orgs/{org}/teams", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByLogin(org, r.PathValue("org"))
		if o == nil {
			return 404, msg("Not Found")
		}
		out := []any{}
		for _, id := range slices.Sorted(maps.Keys(s.Teams)) {
			if s.Teams[id].Org == o.ID {
				out = append(out, s.teamJSON(s.Teams[id]))
			}
		}
		return 200, out
	})
	reg("POST /orgs/{org}/teams", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByLogin(org, r.PathValue("org"))
		if o == nil {
			return 404, msg("Not Found")
		}
		var body struct {
			Name         string `json:"name"`
			Description  string `json:"description"`
			Privacy      string `json:"privacy"`
			ParentTeamID int64  `json:"parent_team_id"`
		}
		if err := json.UnmarshalRead(r.Body, &body); err != nil || body.Name == "" {
			return 400, msg("bad body")
		}
		for _, t := range s.Teams {
			if t.Org == o.ID && t.Slug == body.Name {
				return 422, msg("Name must be unique for this org")
			}
		}
		t := &Team{ID: s.id(), Org: o.ID, Parent: body.ParentTeamID, Slug: body.Name, Description: body.Description,
			Privacy: body.Privacy, Members: map[int64]string{}, Repos: map[int64]string{}}
		s.Teams[t.ID] = t
		return 201, s.teamJSON(t)
	})
	reg("GET /orgs/{org}/teams/{slug}", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByLogin(org, r.PathValue("org"))
		if o == nil {
			return 404, msg("Not Found")
		}
		for _, t := range s.Teams {
			if t.Org == o.ID && t.Slug == r.PathValue("slug") {
				return 200, s.teamJSON(t)
			}
		}
		return 404, msg("Not Found")
	})
	reg("GET /orgs/{org}/teams/{slug}/external-groups", false, func(s *State, org int64, r *http.Request) (int, any) {
		o := s.orgByLogin(org, r.PathValue("org"))
		if o == nil {
			return 404, msg("Not Found")
		}
		for _, t := range s.Teams {
			if t.Org == o.ID && t.Slug == r.PathValue("slug") {
				if t.ExternalGrp {
					return 200, map[string]any{"groups": []any{map[string]any{"group_id": 7, "group_name": "emu-devs"}}}
				}
				return 200, map[string]any{"groups": []any{}}
			}
		}
		return 404, msg("Not Found")
	})
	teamRoute := func(pattern string, h func(s *State, t *Team, r *http.Request) (int, any)) {
		reg(pattern, false, func(s *State, org int64, r *http.Request) (int, any) {
			id, _ := strconv.ParseInt(r.PathValue("team"), 10, 64)
			t := s.Teams[id]
			if s.orgByID(org, r.PathValue("org")) == nil || t == nil || t.Org != org {
				return 404, msg("Not Found")
			}
			return h(s, t, r)
		})
	}
	teamRoute("GET /organizations/{org}/team/{team}", func(s *State, t *Team, _ *http.Request) (int, any) { return 200, s.teamJSON(t) })
	teamRoute("DELETE /organizations/{org}/team/{team}", func(s *State, t *Team, _ *http.Request) (int, any) {
		delete(s.Teams, t.ID)
		for _, c := range s.Teams { // GitHub deletes child teams with the parent
			if c.Parent == t.ID {
				delete(s.Teams, c.ID)
			}
		}
		return 204, nil
	})
	teamRoute("GET /organizations/{org}/team/{team}/repos", func(s *State, t *Team, _ *http.Request) (int, any) {
		out := []any{}
		for _, id := range slices.Sorted(maps.Keys(t.Repos)) {
			if rp := s.Repos[id]; rp != nil {
				out = append(out, s.repoJSON(rp, t.Repos[id]))
			}
		}
		return 200, out
	})
	teamRoute("PUT /organizations/{org}/team/{team}/repos/{owner}/{repo}", func(s *State, t *Team, r *http.Request) (int, any) {
		rp := s.repoByName(t.Org, r.PathValue("owner"), r.PathValue("repo"))
		if rp == nil {
			return 404, msg("Not Found")
		}
		var body struct {
			Permission string `json:"permission"`
		}
		if err := json.UnmarshalRead(r.Body, &body); err != nil {
			return 400, msg("bad body")
		}
		perm := map[string]string{"pull": "read", "push": "write", "triage": "triage", "maintain": "maintain", "admin": "admin"}[body.Permission]
		if perm == "" {
			return 422, msg("invalid permission")
		}
		t.Repos[rp.ID] = perm
		return 204, nil
	})
	teamRoute("GET /organizations/{org}/team/{team}/members", func(s *State, t *Team, _ *http.Request) (int, any) {
		out := []any{}
		for _, u := range slices.Sorted(maps.Keys(t.Members)) {
			if s.Orgs[t.Org].Members[u] == "active" {
				out = append(out, s.userJSON(u, ""))
			}
		}
		return 200, out
	})
	teamRoute("GET /organizations/{org}/team/{team}/memberships/{user}", func(s *State, t *Team, r *http.Request) (int, any) {
		u, ok := s.userByLogin(r.PathValue("user"))
		if !ok || t.Members[u] == "" {
			return 404, msg("Not Found")
		}
		return 200, map[string]any{"role": t.Members[u], "state": s.Orgs[t.Org].Members[u]}
	})
	teamRoute("PUT /organizations/{org}/team/{team}/memberships/{user}", func(s *State, t *Team, r *http.Request) (int, any) {
		u, ok := s.userByLogin(r.PathValue("user"))
		if !ok {
			return 404, msg("Not Found")
		}
		var body struct {
			Role string `json:"role"`
		}
		if err := json.UnmarshalRead(r.Body, &body); err != nil {
			return 400, msg("bad body")
		}
		o := s.Orgs[t.Org]
		if o.Members[u] == "" {
			s.OrgInvitesSent++ // GitHub invites a non-member to the org
			o.Members[u] = "pending"
		}
		t.Members[u] = body.Role
		return 200, map[string]any{"role": body.Role, "state": o.Members[u]}
	})
	teamRoute("DELETE /organizations/{org}/team/{team}/memberships/{user}", func(s *State, t *Team, r *http.Request) (int, any) {
		u, ok := s.userByLogin(r.PathValue("user"))
		if !ok || t.Members[u] == "" {
			return 404, msg("Not Found")
		}
		delete(t.Members, u)
		return 204, nil
	})
	teamRoute("GET /organizations/{org}/team/{team}/teams", func(s *State, t *Team, _ *http.Request) (int, any) {
		out := []any{}
		for _, id := range slices.Sorted(maps.Keys(s.Teams)) {
			if s.Teams[id].Parent == t.ID {
				out = append(out, s.teamJSON(s.Teams[id]))
			}
		}
		return 200, out
	})
	teamRoute("GET /organizations/{org}/team/{team}/team-sync/group-mappings", func(_ *State, t *Team, _ *http.Request) (int, any) {
		return 200, groups(t.Synced)
	})
	return mux
}

func groups(on bool) any {
	if on {
		return map[string]any{"groups": []any{map[string]any{"group_id": "idp-1", "group_name": "idp", "group_description": ""}}}
	}
	return map[string]any{"groups": []any{}}
}

func msg(m string) map[string]any { return map[string]any{"message": m} }

func write(w http.ResponseWriter, st int, body any) {
	if body == nil {
		w.WriteHeader(st)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(st)
	_ = json.MarshalWrite(w, body)
}

func node(kind string, id int64) string { return fmt.Sprintf("%s_%d", kind, id) }

func (s *State) orgByID(auth int64, raw string) *Org {
	id, _ := strconv.ParseInt(raw, 10, 64)
	if id != auth {
		return nil
	}
	return s.Orgs[id]
}

func (s *State) orgByLogin(auth int64, login string) *Org {
	if o := s.Orgs[auth]; o != nil && o.Login == login {
		return o
	}
	return nil
}

func (s *State) userByLogin(login string) (int64, bool) {
	for id, l := range s.Users {
		if l == login {
			return id, true
		}
	}
	return 0, false
}

func (s *State) repoByName(auth int64, owner, name string) *Repo {
	o := s.orgByLogin(auth, owner)
	if o == nil {
		return nil
	}
	for _, r := range s.Repos {
		if r.Org == o.ID && r.Name == name {
			return r
		}
	}
	return nil
}

func (s *State) userJSON(u int64, role string) map[string]any {
	m := map[string]any{"id": u, "login": s.Users[u], "node_id": node("U", u)}
	if role != "" {
		m["role_name"] = role
	}
	return m
}

func (s *State) repoJSON(r *Repo, role string) map[string]any {
	o := s.Orgs[r.Org]
	m := map[string]any{"id": r.ID, "node_id": node("R", r.ID), "name": r.Name, "full_name": o.Login + "/" + r.Name,
		"owner": map[string]any{"id": o.ID, "login": o.Login, "type": "Organization"}, "topics": nonNil(r.Topics)}
	if role != "" {
		m["role_name"] = role
	}
	return m
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func props(r *Repo) []any {
	out := []any{}
	for _, k := range slices.Sorted(maps.Keys(r.Props)) {
		out = append(out, map[string]any{"property_name": k, "value": r.Props[k]})
	}
	return out
}

func (s *State) invitationJSON(r *Repo, i *Invitation) map[string]any {
	return map[string]any{"id": i.ID, "permissions": i.Permission, "invitee": s.userJSON(i.User, ""), "repository": s.repoJSON(r, "")}
}

func (s *State) teamJSON(t *Team) map[string]any {
	m := map[string]any{"id": t.ID, "node_id": node("T", t.ID), "name": t.Slug, "slug": t.Slug, "description": t.Description,
		"privacy": t.Privacy}
	if p := s.Teams[t.Parent]; p != nil {
		m["parent"] = map[string]any{"id": p.ID, "slug": p.Slug}
	}
	return m
}

// AddRepoLocked adds an anonymous repository to org from inside Mutate.
func (f *Fake) AddRepoLocked(s *State, org int64) (repo int64) {
	repo = s.id()
	s.Repos[repo] = &Repo{ID: repo, Org: org, Name: fmt.Sprintf("repo-%d", repo), Props: map[string]string{},
		Collabs: map[int64]string{}, Invitations: map[int64]*Invitation{}}
	return repo
}
