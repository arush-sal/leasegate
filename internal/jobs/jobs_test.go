package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

func TestNextRetryUsesConfiguredBackoff(t *testing.T) {
	w := &RevokeWorker{Backoff: func(a int) time.Duration { return time.Duration(a) * time.Hour }}
	before := time.Now()
	got := w.NextRetry(&river.Job[SpikeRevokeArgs]{JobRow: &rivertype.JobRow{Attempt: 2}})
	if d := got.Sub(before); d < 2*time.Hour || d > 2*time.Hour+time.Minute {
		t.Fatalf("NextRetry delta %v, want ~2h", d)
	}
}

func TestRunOverdueDetectorRejectsBadInterval(t *testing.T) {
	if err := RunOverdueDetector(context.Background(), nil, time.Second, 0, nil, nil); err == nil {
		t.Fatal("want error for every<=0")
	}
}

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

func TestDeadLetterHookOnlyOnFinalAttempt(t *testing.T) {
	var got []int64
	h := DeadLetterHook{OnDeadLetter: func(j *rivertype.JobRow, _ error) { got = append(got, j.ID) }}
	h.HandleError(context.Background(), &rivertype.JobRow{ID: 1, Attempt: 1, MaxAttempts: 3}, context.Canceled)
	h.HandleError(context.Background(), &rivertype.JobRow{ID: 2, Attempt: 3, MaxAttempts: 3}, context.Canceled)
	if len(got) != 1 || got[0] != 2 {
		t.Fatalf("got %v, want [2]", got)
	}
}
