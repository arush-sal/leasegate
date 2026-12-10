package guard

import (
	"fmt"
	"slices"
	"strings"
)

// FindingReason says why one canonical key blocked a check.
type FindingReason string

// Reasons a key blocks a check.
const (
	ReasonProtected     FindingReason = "protected"      // carries the scope's protect tag
	ReasonNoSelection   FindingReason = "no_selection"   // discovered, but not selected MANAGEABLE (unselected or EXCLUDED)
	ReasonNotDiscovered FindingReason = "not_discovered" // no discovery record at all
	ReasonStale         FindingReason = "stale"          // evidence older than the freshness TTL
)

// keyError carries the key and reason of one blocking classification. Its text
// and sentinel are exactly those of the wrapped error.
type keyError struct {
	key    string
	reason FindingReason
	err    error
}

func (e *keyError) Error() string { return e.err.Error() }
func (e *keyError) Unwrap() error { return e.err }

// Finding is one blocking key, safe to show to the caller (keys are not secret).
type Finding struct {
	Key    string
	Reason FindingReason
}

// Findings returns the blocking keys carried by err (a Check error, possibly
// joined or wrapped), in guard order: protected, then unselected/undiscovered,
// then stale.
func Findings(err error) []Finding {
	var out []Finding
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		if ke, ok := e.(*keyError); ok { //nolint:errorlint // the tree is walked explicitly below
			if ke.reason != "" {
				out = append(out, Finding{ke.key, ke.reason})
			}
			return
		}
		switch u := e.(type) { //nolint:errorlint // walking the tree
		case interface{ Unwrap() []error }:
			for _, c := range u.Unwrap() {
				walk(c)
			}
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		}
	}
	walk(err)
	rank := map[FindingReason]int{ReasonProtected: 0, ReasonNoSelection: 1, ReasonNotDiscovered: 1, ReasonStale: 2}
	slices.SortStableFunc(out, func(a, b Finding) int { return rank[a.Reason] - rank[b.Reason] })
	return out
}

func (f Finding) text() string {
	switch f.Reason {
	case ReasonProtected:
		return fmt.Sprintf("parent %s carries the protect tag", f.Key)
	case ReasonNoSelection:
		return fmt.Sprintf("parent %s has no MANAGEABLE selection", f.Key)
	case ReasonNotDiscovered:
		return fmt.Sprintf("parent %s has not been discovered yet", f.Key)
	case ReasonStale:
		return fmt.Sprintf("parent %s ownership evidence is stale", f.Key)
	}
	return ""
}

const maxDetail = 3

// Detail is a safe, human-readable sentence naming the blocking parent keys
// and reasons in err ("" when err carries none). It never includes the
// underlying error text, only canonical resource keys.
func Detail(err error) string {
	fs := Findings(err)
	if len(fs) == 0 {
		return ""
	}
	parts := make([]string, 0, maxDetail)
	for _, f := range fs[:min(len(fs), maxDetail)] {
		parts = append(parts, f.text())
	}
	s := strings.Join(parts, "; ")
	if n := len(fs) - maxDetail; n > 0 {
		s += fmt.Sprintf("; and %d more", n)
	}
	return s
}
