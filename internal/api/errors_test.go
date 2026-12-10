package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/observability"
	"github.com/arush-sal/leasegate/internal/policy"
)

// Wrapped guard and policy errors carry canonical keys and internal wording;
// the client sees only the code and a fixed message, the log no key either.
func TestFailHidesInternalErrorText(t *testing.T) {
	const key = "mock/s1/res/secret-target"
	for _, err := range []error{
		fmt.Errorf("%w: %q", guard.ErrProtectedTerraform, key),
		errors.Join(fmt.Errorf("%w: %q: no evidence", guard.ErrOwnershipUnknown, key)),
		fmt.Errorf("%w: %q is PRESENT", guard.ErrEdgeExists, key),
		fmt.Errorf("%w: %q", guard.ErrUnsafeRevocation, key),
		fmt.Errorf("%w: groups verified at 2026-01-01T00:00:00Z", policy.ErrRoleStale),
		fmt.Errorf("%w: undefined decision in %s", policy.ErrPolicyError, key),
		fmt.Errorf("%w: unknown action %q", policy.ErrInvalidRequest, key),
		fmt.Errorf("%w: %q", domain.ErrNotFound, key),
		fmt.Errorf("db: %s", key),
	} {
		var logs bytes.Buffer
		s := &server{d: Deps{Logger: slog.New(slog.NewTextHandler(&logs, nil))}}
		w := httptest.NewRecorder()
		s.fail(w, httptest.NewRequest(http.MethodPost, "/api/v1/requests", nil), err)
		var b errorBody
		if e := json.Unmarshal(w.Body.Bytes(), &b); e != nil {
			t.Fatal(e)
		}
		_, code := classify(err)
		if b.Code != code || b.Message == "" {
			t.Errorf("%v: body %s", err, w.Body)
		}
		for _, leak := range []string{key, "guard:", "policy:", "2026-01-01"} {
			if strings.Contains(b.Message, leak) {
				t.Errorf("%v: client message %q leaks %q", err, b.Message, leak)
			}
		}
		// Every outcome, 500 included, logs a class and the correlation id, never wrapped detail.
		if strings.Contains(logs.String(), key) || strings.Contains(logs.String(), "2026-01-01") {
			t.Errorf("%v: log leaks error detail: %s", err, logs.String())
		}
		if code == codeInternal && (!strings.Contains(logs.String(), "error_class=") || !strings.Contains(logs.String(), "correlation_id=")) {
			t.Errorf("%v: 500 log lacks class or correlation id: %s", err, logs.String())
		}
	}
	// Caller errors built by the API keep their specific message.
	w := httptest.NewRecorder()
	(&server{d: Deps{Logger: slog.New(slog.DiscardHandler)}}).fail(w, httptest.NewRequest(http.MethodGet, "/", nil),
		errf(http.StatusBadRequest, domain.ErrCodeInvalidRequest, "limit must be 1..200"))
	if !strings.Contains(w.Body.String(), "limit must be 1..200") {
		t.Errorf("apiError message lost: %s", w.Body)
	}
}

func TestErrClassDropsDetail(t *testing.T) {
	root := errors.New("secret mock/s1/res/x")
	for _, err := range []error{root, fmt.Errorf("ctx: %w", root), errors.Join(fmt.Errorf("a: %w", root), root)} {
		if c := observability.ErrClass(err); c != "*errors.errorString" {
			t.Errorf("observability.ErrClass(%v) = %q", err, c)
		}
	}
	if c := observability.ErrClass(&apiError{}); c != "*api.apiError" {
		t.Errorf("observability.ErrClass(apiError) = %q", c)
	}
}

// An actor idle for a full refill window is dropped (its bucket is full, so
// a fresh limiter is equivalent); an active actor keeps its spent budget.
func TestLimiterPrunesIdleActors(t *testing.T) {
	l := newLimiter(2)
	t0 := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	busy, idle := uuid.New(), uuid.New()
	for range 2 {
		if _, ok := l.allow(busy, t0); !ok {
			t.Fatal("budget denied early")
		}
	}
	l.allow(idle, t0)
	for range 1000 {
		l.allow(uuid.New(), t0)
	}
	if _, ok := l.allow(busy, t0.Add(45*time.Second)); !ok {
		t.Fatal("refilled budget denied")
	}
	// The first call after a minute sweeps: idle and the 1000 one-off actors
	// go, busy (seen 15 s ago) keeps its nearly spent bucket.
	l.allow(busy, t0.Add(time.Minute))
	if _, ok := l.allow(busy, t0.Add(time.Minute)); ok {
		t.Fatal("sweep reset an active actor's spent budget")
	}
	if n := len(l.m); n != 1 {
		t.Fatalf("limiter holds %d actors after the idle window, want 1", n)
	}
}

// A guard denial names the blocking parent keys and reason in `detail` (keys are
// shown in the UI already); the underlying error text and other codes get none.
func TestFailAddsOwnershipDetail(t *testing.T) {
	const acct = "aws/111122223333"
	st := &detailStore{}
	g, err := guard.New(st, time.Hour, func() time.Time { return time.Unix(1_800_000_000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	_, gerr := g.Check(t.Context(), guard.Operation{ResourceKeys: []string{acct}, EdgeKey: "aws/111122223333/iam/user/bob/p", Duration: time.Hour})
	body := func(err error) errorBody {
		s := &server{d: Deps{Logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}}
		w := httptest.NewRecorder()
		s.fail(w, httptest.NewRequest(http.MethodPost, "/api/v1/requests", nil), err)
		var b errorBody
		if e := json.Unmarshal(w.Body.Bytes(), &b); e != nil {
			t.Fatal(e)
		}
		return b
	}
	b := body(errors.Join(gerr, errors.New("other")))
	if b.Code != domain.ErrCodeOwnershipUnknown || !strings.Contains(b.Detail, "parent "+acct+" has no MANAGEABLE selection") {
		t.Fatalf("%+v", b)
	}
	if strings.Contains(b.Detail+b.Message, "guard:") {
		t.Fatalf("leaks: %+v", b)
	}
	if d := body(fmt.Errorf("%w: %q", policy.ErrPolicyDenied, acct)).Detail; d != "" {
		t.Fatalf("policy denial detail %q", d)
	}
}

// detailStore: the account is discovered but not selected, so it is UNKNOWN.
type detailStore struct{}

func (detailStore) TerraformEvidence(context.Context, string) (guard.Evidence, bool, error) {
	return guard.Evidence{Status: guard.Unknown, VerifiedAt: time.Unix(1_800_000_000, 0)}, true, nil
}
func (detailStore) Edge(context.Context, string) (guard.Edge, bool, error) {
	return guard.Edge{}, false, nil
}
func (detailStore) EdgeParents(_ context.Context, k string) ([]string, bool, error) {
	return []string{"aws/111122223333"}, true, nil
}
