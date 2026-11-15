package guard_test

import (
	"errors"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/guard"
)

// TestEmergencyCaps (FLOW-004, T-29): 3600 s hard cap and the per-day count.
func TestEmergencyCaps(t *testing.T) {
	for _, c := range []struct {
		d             time.Duration
		recent, maxPD int
		want          error
	}{
		{time.Hour, 0, 3, nil},
		{time.Hour, 2, 3, nil},
		{time.Hour + time.Second, 0, 3, guard.ErrEmergencyCap},
		{0, 0, 3, guard.ErrInvalidOperation},
		{time.Hour, 3, 3, guard.ErrEmergencyDailyCap},
		{time.Hour, 0, 0, guard.ErrEmergencyDailyCap}, // unset cap fails closed
		{time.Hour, -1, 3, guard.ErrInvalidOperation},
	} {
		if err := guard.CheckEmergency(c.d, c.recent, c.maxPD); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("CheckEmergency(%v, %d, %d) = %v, want %v", c.d, c.recent, c.maxPD, err, c.want)
		}
	}
}
