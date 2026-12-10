package scopes

import "testing"

func TestParentFindingClassification(t *testing.T) {
	for _, c := range []struct {
		f                 ParentFinding
		fail, warn, gauge bool
	}{
		{ParentFinding{Requestable: true}, true, false, true},
		{ParentFinding{Requestable: true, ByDesign: true}, true, false, false}, // by design never excuses a requestable scope
		{ParentFinding{}, false, true, true},
		{ParentFinding{ByDesign: true}, false, false, false},
	} {
		if c.f.Fail() != c.fail || c.f.Warn() != c.warn || (c.f.Gauge() == 1) != c.gauge {
			t.Errorf("%+v: fail=%v warn=%v gauge=%v", c.f, c.f.Fail(), c.f.Warn(), c.f.Gauge())
		}
	}
}
