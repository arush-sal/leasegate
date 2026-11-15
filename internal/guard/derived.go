package guard

import (
	"context"
	"crypto/sha256"
	"fmt"
)

// DerivedParents wraps a Store for providers whose edges are requestable
// before they exist (AWS IAM): an edge key with no stored row gets its
// canonical parents from Derive (the provider key grammar), and its evidence
// is the worst over those parents with the oldest observation, as the store
// computes for a stored edge. A stored row always wins; a key Derive rejects
// stays unknown.
type DerivedParents struct {
	Store
	Derive func(edgeKey string) (parents []string, ok bool)
}

// EdgeParents implements Store.
func (d DerivedParents) EdgeParents(ctx context.Context, edgeKey string) ([]string, bool, error) {
	p, ok, err := d.Store.EdgeParents(ctx, edgeKey)
	if err != nil || ok || d.Derive == nil {
		return p, ok, err
	}
	p, ok = d.Derive(edgeKey)
	return p, ok && len(p) > 0, nil
}

// TerraformEvidence implements Store.
func (d DerivedParents) TerraformEvidence(ctx context.Context, key string) (Evidence, bool, error) {
	e, ok, err := d.Store.TerraformEvidence(ctx, key)
	if err != nil || ok || d.Derive == nil {
		return e, ok, err
	}
	parents, ok := d.Derive(key)
	if !ok || len(parents) == 0 {
		return Evidence{}, false, nil
	}
	out := Evidence{Status: ConfirmedNonTerraform}
	h := sha256.New()
	for _, p := range parents {
		pe, ok, err := d.Store.TerraformEvidence(ctx, p)
		if err != nil {
			return Evidence{}, false, err
		}
		if !ok {
			pe.Status = Unknown
		}
		switch {
		case pe.Status == ProtectedTerraform:
			out.Status = ProtectedTerraform
		case pe.Status != ConfirmedNonTerraform && out.Status != ProtectedTerraform:
			out.Status = Unknown
		}
		if out.VerifiedAt.IsZero() || pe.VerifiedAt.Before(out.VerifiedAt) {
			out.VerifiedAt = pe.VerifiedAt
		}
		fmt.Fprintf(h, "%s %s %s\n", p, pe.Status, pe.Digest)
	}
	out.Digest = fmt.Sprintf("sha256:%x", h.Sum(nil))
	return out, true, nil
}
