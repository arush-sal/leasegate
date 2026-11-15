package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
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
