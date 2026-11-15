package guard

import (
	"fmt"
	"time"
)

// CheckEmergency is the Go hard check on an emergency grant (FLOW-004,
// T-29), independent of OPA: d within (0, EmergencyMaxDuration] and recent
// (the beneficiary's emergency requests in the last 24 h, counted under its
// lock) below maxPerDay. A non-positive maxPerDay fails closed.
func CheckEmergency(d time.Duration, recent, maxPerDay int) error {
	switch {
	case d <= 0 || recent < 0:
		return fmt.Errorf("%w: emergency duration %v, recent %d", ErrInvalidOperation, d, recent)
	case d > EmergencyMaxDuration:
		return fmt.Errorf("%w: %v", ErrEmergencyCap, d)
	case recent >= maxPerDay:
		return fmt.Errorf("%w: %d of %d in 24h", ErrEmergencyDailyCap, recent, maxPerDay)
	}
	return nil
}
