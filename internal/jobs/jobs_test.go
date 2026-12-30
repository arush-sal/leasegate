package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
)

func TestExpBackoffBounds(t *testing.T) {
	b := ExpBackoff(time.Second, 10*time.Second)
	for attempt, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second, 4: 8 * time.Second, 5: 10 * time.Second, 50: 10 * time.Second} {
		for range 50 {
			got := b(attempt)
			if got < want*8/10 || got > want*12/10 {
				t.Fatalf("attempt %d: got %v want ~%v (+-20%%)", attempt, got, want)
			}
		}
	}
}

func TestNextRetryUsesConfiguredBackoff(t *testing.T) {
	w := &Worker{Options: Options{Backoff: func(a int) time.Duration { return time.Duration(a) * time.Hour }}}
	j := &job[ProvisionArgs]{w: w}
	before := time.Now()
	got := j.NextRetry(&river.Job[ProvisionArgs]{JobRow: &rivertype.JobRow{Attempt: 2}})
	if d := got.Sub(before); d < 2*time.Hour || d > 2*time.Hour+time.Minute {
		t.Fatalf("NextRetry delta %v, want ~2h", d)
	}
}

func TestDeadLetterHookOnlyOnFinalNonCancelAttempt(t *testing.T) {
	var got []int64
	h := DeadLetterHook{OnDeadLetter: func(j *rivertype.JobRow, _ error) { got = append(got, j.ID) }}
	ctx := context.Background()
	h.HandleError(ctx, &rivertype.JobRow{ID: 1, Attempt: 1, MaxAttempts: 3}, context.Canceled)
	h.HandleError(ctx, &rivertype.JobRow{ID: 2, Attempt: 3, MaxAttempts: 3}, context.Canceled)
	h.HandleError(ctx, &rivertype.JobRow{ID: 3, Attempt: 3, MaxAttempts: 3}, river.JobCancel(errors.New("held")))
	h.HandlePanic(ctx, &rivertype.JobRow{ID: 4, Attempt: 3, MaxAttempts: 3}, "boom", "")
	if len(got) != 2 || got[0] != 2 || got[1] != 4 {
		t.Fatalf("got %v, want [2 4]", got)
	}
}

// Guard failures map to the most severe reason; anything unrecognised fails
// closed as OWNERSHIP_UNKNOWN, never as an allow.
func TestGuardReason(t *testing.T) {
	for err, want := range map[error]domain.ReasonCode{
		guard.ErrProtectedTerraform:                                             domain.ReasonProtectedTerraform,
		errors.Join(guard.ErrProtectedTerraform, guard.ErrEvidenceStale):        domain.ReasonProtectedTerraform,
		guard.ErrEvidenceStale:                                                  domain.ReasonEvidenceStale,
		guard.ErrOwnershipUnknown:                                               domain.ReasonOwnershipUnknown,
		fmt.Errorf("%w: %w", guard.ErrOwnershipUnknown, guard.ErrEvidenceStale): domain.ReasonEvidenceStale,
		guard.ErrEdgeExists:                                                     domain.ReasonAlreadyHasAccess,
		guard.ErrScopeMismatch:                                                  domain.ReasonScopeConflict,
		guard.ErrInvalidOperation:                                               domain.ReasonOwnershipUnknown,
		errors.New("other"):                                                     domain.ReasonOwnershipUnknown,
	} {
		if got := guardReason(err); got != want {
			t.Errorf("guardReason(%v) = %s, want %s", err, got, want)
		}
	}
}

func TestPolicyReason(t *testing.T) {
	if got := policyReason(fmt.Errorf("x: %w", policy.ErrPolicyError)); got != domain.ReasonPolicyEvaluationError {
		t.Errorf("policy error -> %s", got)
	}
	if got := policyReason(policy.ErrPolicyDenied); got != domain.ReasonPolicyDenied {
		t.Errorf("denied -> %s", got)
	}
}

func TestRunOverdueDetectorRejectsBadInterval(t *testing.T) {
	if err := (&Worker{}).RunOverdueDetector(context.Background(), 0, nil, nil); err == nil {
		t.Fatal("want error for every<=0")
	}
}

type fakeAuthz struct {
	rec audit.DecisionRecord
	err error
}

func (f fakeAuthz) AuthorizeProvision(context.Context, Provision) (audit.DecisionRecord, error) {
	return f.rec, f.err
}

// Whatever an authorizer returns, the recorded decision is self-consistent
// (Allow == Code ALLOW, as RecordDecision requires) and only a clean allow passes.
func TestAuthorizeNormalizesDecision(t *testing.T) {
	boom := fmt.Errorf("%w: bundle", policy.ErrPolicyError)
	for name, c := range map[string]struct {
		f        fakeAuthz
		code     string
		allow    bool
		wantErr  error
		wantNone bool
	}{
		"nil authorizer":      {code: "DENY_POLICY_ERROR", wantErr: policy.ErrPolicyError},
		"allow":               {f: fakeAuthz{rec: audit.DecisionRecord{Allow: true}}, code: "ALLOW", allow: true, wantNone: true},
		"allow with error":    {f: fakeAuthz{rec: audit.DecisionRecord{Allow: true, Code: "ALLOW"}, err: boom}, code: "DENY", wantErr: policy.ErrPolicyError},
		"deny without error":  {f: fakeAuthz{rec: audit.DecisionRecord{Code: "ALLOW"}}, code: "DENY", wantErr: policy.ErrPolicyDenied},
		"policy error record": {f: fakeAuthz{rec: audit.DecisionRecord{Code: "DENY_POLICY_ERROR"}, err: boom}, code: "DENY_POLICY_ERROR", wantErr: policy.ErrPolicyError},
	} {
		w := &Worker{}
		if name != "nil authorizer" {
			w.Authorizer = c.f
		}
		rec, err := w.authorize(context.Background(), Provision{})
		if rec.Code != c.code || rec.Allow != c.allow || rec.ID == uuid.Nil || rec.GuardResult != "PASS" || rec.Entrypoint == "" {
			t.Errorf("%s: record %+v", name, rec)
		}
		if c.wantNone != (err == nil) || (c.wantErr != nil && !errors.Is(err, c.wantErr)) {
			t.Errorf("%s: err %v, want %v", name, err, c.wantErr)
		}
	}
}

func TestInviteTTLDefaultsTo24h(t *testing.T) {
	if got := (&Worker{}).inviteTTL(); got != 24*time.Hour {
		t.Fatalf("default inviteTTL = %v, want 24h (owner decision 2026-11-29)", got)
	}
	if got := (&Worker{Options: Options{InviteTTL: time.Hour}}).inviteTTL(); got != time.Hour {
		t.Fatalf("configured inviteTTL = %v, want 1h", got)
	}
}

func TestDiscoveryBudget(t *testing.T) {
	for _, c := range []struct {
		o    Options
		want time.Duration
	}{
		{Options{}, 40 * time.Second},
		{Options{JobTimeout: time.Minute}, 40 * time.Second},
		{Options{JobTimeout: 6 * time.Second}, 4 * time.Second},
		{Options{JobTimeout: time.Minute, DiscoveryBudget: 10 * time.Second}, 10 * time.Second},
	} {
		if got := (&Worker{Options: c.o}).discoveryBudget(); got != c.want {
			t.Errorf("%+v: budget %v, want %v", c.o, got, c.want)
		}
	}
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	w := &Worker{Store: &postgres.Store{Pool: pool}, Options: Options{JobTimeout: time.Minute, RescueAfter: 2 * time.Minute,
		DiscoveryBudget: time.Minute}}
	if _, err := w.NewClient(); err == nil {
		t.Fatal("a discovery budget at the job timeout must be refused")
	}
}
