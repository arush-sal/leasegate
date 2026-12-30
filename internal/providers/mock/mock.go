// Package mock is the Phase 1 provider: in-memory, or backed by a JSON file
// (atomic rename) so a killed worker process and the test share state (T-25).
// It returns observations only, like a real adapter. Test hooks: BeforeApply, AfterApply,
// AfterPreflight, FailNext, ReadbackLag, Outcome, AttrDrift, Accept, Seed, Delay and call
// counters.
package mock

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/providers"
)

// Edge is one mock provider edge.
type Edge struct {
	Present    bool              `json:"present"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Invitation string            `json:"invitation,omitempty"` // pending invite id
	Pending    map[string]string `json:"pending,omitempty"`    // attributes once the invite is accepted
	CreatedBy  uuid.UUID         `json:"created_by,omitzero"`  // the Apply operation that created it (creation evidence)
}

// state is everything shared through the file.
type state struct {
	Edges     map[string]*Edge                `json:"edges"`
	Resources map[string][]providers.Resource `json:"resources"` // by scope key
	Calls     map[string]int                  `json:"calls"`
	Lag       int                             `json:"readback_lag"`
	Invite    bool                            `json:"invite"`
	Delay     map[string]int64                `json:"delay_ns"` // sleep after the mutation or read (race window)
}

// Provider is the mock adapter. Safe for concurrent use within a process;
// across processes the file is last-writer-wins.
// ponytail: no cross-process lock; tests run one writer process at a time.
type Provider struct {
	// BeforeApply runs when Apply is called, before it touches the edge (a
	// test helper process calls os.Exit here: the write marker is persisted,
	// the write never happens).
	BeforeApply func(providers.Operation)
	// AfterApply runs after Apply mutated the edge and saved, before it
	// returns (a test helper process calls os.Exit here).
	AfterApply func(providers.Operation)
	// AfterPreflight runs after Preflight returned its evidence (an
	// out-of-band write between preflight and Apply).
	AfterPreflight func()
	// AfterInspect runs once Inspect has taken its observation, before it
	// returns (and before any Delay): a deterministic stand-in for sleeping
	// to hold a caller inside its read.
	AfterInspect func()
	// PageSize > 0 makes Discover return at most PageSize resources per chunk (the cursor is the next offset).
	PageSize int

	path string
	mu   sync.Mutex
	mem  state
	fail map[string]error
}

// New returns a mock; path "" keeps state in memory only.
func New(path string) *Provider { return &Provider{path: path, fail: map[string]error{}} }

// do loads state, runs f under the lock, then saves.
func (p *Provider) do(kind string, f func(s *state) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, err := p.load()
	if err != nil {
		return err
	}
	if kind != "" {
		s.Calls[kind]++
	}
	var ferr error
	if e := p.fail[kind]; e != nil && kind != "" {
		delete(p.fail, kind)
		ferr = e
	} else {
		ferr = f(&s)
	}
	if err := p.save(s); err != nil {
		return err
	}
	return ferr
}

func (p *Provider) load() (state, error) {
	s := p.mem
	if p.path != "" {
		s = state{}
		b, err := os.ReadFile(p.path)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return s, err
		default:
			if err := json.Unmarshal(b, &s); err != nil {
				return s, fmt.Errorf("mock: state %s: %w", p.path, err)
			}
		}
	}
	if s.Edges == nil {
		s.Edges = map[string]*Edge{}
	}
	if s.Resources == nil {
		s.Resources = map[string][]providers.Resource{}
	}
	if s.Calls == nil {
		s.Calls = map[string]int{}
	}
	if s.Delay == nil {
		s.Delay = map[string]int64{}
	}
	return s, nil
}

func (p *Provider) save(s state) error {
	if p.path == "" {
		p.mem = s
		return nil
	}
	b, err := json.Marshal(s, json.Deterministic(true))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.path), ".mock-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p.path)
}

func hash(attrs map[string]string) string {
	h := sha256.New()
	for _, k := range slices.Sorted(maps.Keys(attrs)) {
		fmt.Fprintf(h, "%s=%s\n", k, attrs[k])
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil))
}

func observe(t providers.Target, present bool, e *Edge) providers.ObservedState {
	o := providers.ObservedState{Target: t, Present: present, ObservedAt: time.Now(), Invitation: e.Invitation}
	if present {
		o.Attributes = maps.Clone(e.Attributes)
		o.Hash = hash(e.Attributes)
	}
	if present || e.Invitation != "" {
		o.CreatedByOperation = e.CreatedBy
	}
	return o
}

func expected(op providers.Operation) map[string]string {
	return map[string]string{"principal": op.PrincipalID, "kind": op.Entitlement.Kind, "permission": op.Entitlement.Permission}
}

func edgeOf(s *state, key string) *Edge {
	if s.Edges[key] == nil {
		s.Edges[key] = &Edge{}
	}
	return s.Edges[key]
}

// Discover implements providers.Provider: the scope's resources in PageSize chunks. A cursor past the end
// (resources removed since) ends the pass.
func (p *Provider) Discover(_ context.Context, scope providers.Scope, cursor string) (out []providers.Resource, next string, err error) {
	from := 0
	if cursor != "" {
		if from, err = strconv.Atoi(cursor); err != nil || from < 0 {
			return nil, "", fmt.Errorf("mock: %w: bad discovery cursor %q", providers.ErrPermanent, cursor)
		}
	}
	err = p.do("Discover", func(s *state) error {
		all := s.Resources[scope.ScopeKey]
		from = min(from, len(all))
		to := len(all)
		if p.PageSize > 0 {
			to = min(to, from+p.PageSize)
		}
		out = slices.Clone(all[from:to])
		if to < len(all) {
			next = strconv.Itoa(to)
		}
		return nil
	})
	return out, next, err
}

// Inspect implements providers.Provider. A Delay("Inspect") returns the
// observation that late, so concurrent callers act on the same stale read.
func (p *Provider) Inspect(_ context.Context, t providers.Target) (o providers.ObservedState, err error) {
	var delay time.Duration
	err = p.do("Inspect", func(s *state) error {
		e := edgeOf(s, t.EdgeKey)
		o = observe(t, e.Present, e)
		delay = time.Duration(s.Delay["Inspect"])
		return nil
	})
	if err == nil && p.AfterInspect != nil {
		p.AfterInspect()
	}
	time.Sleep(delay)
	return
}

// Plan implements providers.Provider: one APPLY plus its REVOKE rollback.
func (p *Provider) Plan(_ context.Context, req providers.ApprovedRequest, observed providers.ObservedState) (pl providers.Plan, err error) {
	err = p.do("Plan", func(*state) error {
		op := providers.Operation{Kind: providers.OpApply, Target: req.Target, Entitlement: req.Entitlement,
			ApprovedDiffHash: req.ApprovedDiffHash, PrincipalID: req.Target.PrincipalID, Precondition: observed,
			RetryClass: providers.RetryTransient}
		rb := op
		rb.Kind = providers.OpRevoke
		pl = providers.Plan{GrantID: req.GrantID, ApprovedDiffHash: req.ApprovedDiffHash,
			Operations: []providers.Operation{op}, Rollback: []providers.Operation{rb}}
		return nil
	})
	return
}

// Preflight implements providers.Provider: a fresh readback of the target.
func (p *Provider) Preflight(_ context.Context, pl providers.Plan) (ev providers.Evidence, err error) {
	err = p.do("Preflight", func(s *state) error {
		if len(pl.Operations) == 0 {
			return fmt.Errorf("mock: empty plan: %w", providers.ErrPermanent)
		}
		t := pl.Operations[0].Target
		e := edgeOf(s, t.EdgeKey)
		ev.Observed = observe(t, e.Present, e)
		ev.Digest = hash(map[string]string{"edge": t.EdgeKey, "present": fmt.Sprint(e.Present), "hash": ev.Observed.Hash})
		return nil
	})
	if err == nil && p.AfterPreflight != nil {
		p.AfterPreflight()
	}
	return
}

// Apply implements providers.Provider (idempotent).
func (p *Provider) Apply(_ context.Context, op providers.Operation) (r providers.OperationResult, err error) {
	if p.BeforeApply != nil {
		p.BeforeApply(op)
	}
	var delay time.Duration
	err = p.do("Apply", func(s *state) error {
		e := edgeOf(s, op.Target.EdgeKey)
		delay = time.Duration(s.Delay["Apply"])
		switch {
		case e.Present:
			r.Outcome = providers.OutcomeNoopAlreadyPresent
		case s.Invite:
			if e.Invitation == "" {
				e.Invitation, e.Pending, e.CreatedBy = "inv-"+op.ID.String(), expected(op), op.ID
			}
			r = providers.OperationResult{Outcome: providers.OutcomeInvited, InvitationID: e.Invitation}
		default:
			e.Present, e.Attributes, e.CreatedBy = true, expected(op), op.ID
			r.Outcome = providers.OutcomeApplied
		}
		r.ProviderRequestID = "mock-" + op.ID.String()
		return nil
	})
	if err != nil {
		return r, err
	}
	if p.AfterApply != nil {
		p.AfterApply(op)
	}
	time.Sleep(delay)
	return r, nil
}

func (p *Provider) verify(kind string, op providers.Operation, lagged bool) (v providers.Verification, err error) {
	err = p.do(kind, func(s *state) error {
		e := edgeOf(s, op.Target.EdgeKey)
		present := e.Present
		if s.Lag > 0 {
			s.Lag--
			present = lagged
		}
		v.Present = present
		v.Observed = observe(op.Target, present, e)
		v.MatchesExpected = present && e.Present && maps.Equal(e.Attributes, expected(op))
		return nil
	})
	return
}

// VerifyApply implements providers.Provider. A lagging readback reports absent.
func (p *Provider) VerifyApply(_ context.Context, op providers.Operation) (providers.Verification, error) {
	return p.verify("VerifyApply", op, false)
}

// Revoke implements providers.Provider (idempotent; also cancels a pending invite).
func (p *Provider) Revoke(_ context.Context, op providers.Operation) (r providers.OperationResult, err error) {
	var delay time.Duration
	err = p.do("Revoke", func(s *state) error {
		e := edgeOf(s, op.Target.EdgeKey)
		delay = time.Duration(s.Delay["Revoke"])
		r.Outcome = providers.OutcomeApplied
		if !e.Present && e.Invitation == "" {
			r.Outcome = providers.OutcomeNoopAlreadyPresent
		}
		*e = Edge{}
		r.ProviderRequestID = "mock-" + op.ID.String()
		return nil
	})
	if err == nil {
		time.Sleep(delay)
	}
	return r, err
}

// CancelInvitation implements providers.Provider: it withdraws the pending
// invitation id (a later Accept then fails) and never touches the edge.
func (p *Provider) CancelInvitation(_ context.Context, op providers.Operation, id string) (r providers.OperationResult, err error) {
	err = p.do("CancelInvitation", func(s *state) error {
		e := edgeOf(s, op.Target.EdgeKey)
		r.Outcome = providers.OutcomeNoopAlreadyPresent
		if id != "" && e.Invitation == id {
			e.Invitation, e.Pending = "", nil
			r.Outcome = providers.OutcomeApplied
		}
		r.ProviderRequestID = "mock-" + op.ID.String()
		return nil
	})
	return r, err
}

// VerifyRevoke implements providers.Provider. A lagging readback still reports
// the edge present (T-26).
func (p *Provider) VerifyRevoke(_ context.Context, op providers.Operation) (providers.Verification, error) {
	return p.verify("VerifyRevoke", op, true)
}

// Reconcile implements providers.Provider. Drift scans are out of Phase 1 scope.
func (p *Provider) Reconcile(context.Context, providers.Scope) ([]providers.Difference, error) {
	return nil, p.do("Reconcile", func(*state) error { return nil })
}

// --- test hooks (no call counted) ---

func (p *Provider) set(f func(s *state)) {
	if err := p.do("", func(s *state) error { f(s); return nil }); err != nil {
		panic(fmt.Sprintf("mock: %v", err))
	}
}

// Calls returns how many times method kind ("Apply", "Revoke", ...) ran. It
// only reads: saving here could overwrite a concurrent write by another
// process sharing the state file.
func (p *Provider) Calls(kind string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, err := p.load()
	if err != nil {
		panic(fmt.Sprintf("mock: %v", err))
	}
	return s.Calls[kind]
}

// FailNext makes the next call of kind return err (wrap providers.ErrPermanent
// for a permanent failure). In-process only.
func (p *Provider) FailNext(kind string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail[kind] = err
}

// ReadbackLag makes the next n Verify* readbacks report the pre-write state.
func (p *Provider) ReadbackLag(n int) { p.set(func(s *state) { s.Lag = n }) }

// Outcome makes later Apply calls return o (INVITED or APPLIED).
func (p *Provider) Outcome(o providers.Outcome) {
	p.set(func(s *state) { s.Invite = o == providers.OutcomeInvited })
}

// ErrNoInvitation is Accept on an edge with no pending invitation (never
// issued, already accepted, or cancelled): no access is created.
var ErrNoInvitation = errors.New("mock: no pending invitation")

// Accept accepts the pending invitation on edge.
func (p *Provider) Accept(edge string) error {
	var err error
	p.set(func(s *state) {
		e := edgeOf(s, edge)
		if e.Invitation == "" {
			err = fmt.Errorf("%w on %s", ErrNoInvitation, edge)
			return
		}
		e.Present, e.Attributes, e.Invitation, e.Pending = true, e.Pending, "", nil
	})
	return err
}

// AttrDrift changes edge attributes out of band (T-32).
func (p *Provider) AttrDrift(edge string) {
	p.set(func(s *state) {
		e := edgeOf(s, edge)
		e.Attributes = maps.Clone(e.Attributes)
		if e.Attributes == nil {
			e.Attributes = map[string]string{}
		}
		e.Attributes["drift"] = "out-of-band"
	})
}

// Seed creates a preexisting, not broker-created edge (T-04).
func (p *Provider) Seed(edge string, attrs map[string]string) {
	p.set(func(s *state) { *edgeOf(s, edge) = Edge{Present: true, Attributes: maps.Clone(attrs)} })
}

// DirectAdd creates the edge out of band (external automation, a team) with
// no creation evidence, leaving any pending invitation in place.
func (p *Provider) DirectAdd(edge string, attrs map[string]string) {
	p.set(func(s *state) {
		e := edgeOf(s, edge)
		e.Present, e.Attributes, e.CreatedBy = true, maps.Clone(attrs), uuid.Nil
	})
}

// AddResource adds a resource Discover returns for scopeKey.
func (p *Provider) AddResource(scopeKey string, r providers.Resource) {
	p.set(func(s *state) { s.Resources[scopeKey] = append(s.Resources[scopeKey], r) })
}

// Delay makes method kind ("Apply", "Revoke" or "Inspect") sleep d after
// mutating or reading (a crash or race window); persisted, so it reaches a
// worker process.
func (p *Provider) Delay(kind string, d time.Duration) {
	p.set(func(s *state) { s.Delay[kind] = int64(d) })
}
