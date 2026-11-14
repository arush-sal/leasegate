package policy

import (
	"context"
	"sync"
)

// FakeGroupVerifier is an in-memory GroupVerifier for tests and local dev.
// Members is keyed "group|email" (lowercase).
type FakeGroupVerifier struct {
	mu      sync.Mutex
	Members map[string]bool
	Err     error
	Calls   map[string]int
}

func (f *FakeGroupVerifier) IsMember(_ context.Context, group, email string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Calls == nil {
		f.Calls = map[string]int{}
	}
	f.Calls[group+"|"+email]++
	if f.Err != nil {
		return false, f.Err
	}
	return f.Members[group+"|"+email], nil
}
