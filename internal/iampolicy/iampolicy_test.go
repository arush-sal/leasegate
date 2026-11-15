package iampolicy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/arush-sal/leasegate/internal/iampolicy"
)

// Phase 2 contract stub: until workstream A implements the analyzer, every
// entry point fails closed (error, or a result that demands acknowledgment).
func TestStubFailsClosed(t *testing.T) {
	if _, err := iampolicy.Parse(`{"Version":"2012-10-17","Statement":[]}`); !errors.Is(err, iampolicy.ErrNotImplemented) {
		t.Fatalf("Parse err = %v, want ErrNotImplemented", err)
	}
	a := iampolicy.Analyze(iampolicy.Document{}, nil)
	if !a.RequiresAck || len(a.Warnings) == 0 || a.Warnings[0].Code != iampolicy.WarnUnverifiedScope {
		t.Fatalf("Analyze = %+v, want RequiresAck with UNVERIFIED_SCOPE", a)
	}
	if w := iampolicy.Simulate(context.Background(), nil, iampolicy.Document{}, a); len(w) == 0 || w[0].Code != iampolicy.WarnSimulatorUnavailable {
		t.Fatalf("Simulate(nil) = %+v, want SIMULATOR_UNAVAILABLE", w)
	}
	if tr, err := iampolicy.AnalyzeTrust("{}", "111122223333", "arn:aws:iam::111122223333:user/a", "AIDAEXAMPLE"); err == nil || tr.Verdict != iampolicy.TrustUnverified {
		t.Fatalf("AnalyzeTrust = %+v, %v, want UNVERIFIED and an error", tr, err)
	}
}
