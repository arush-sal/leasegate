package scopes

import (
	"context"

	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// ParentFinding is an approved cluster scope whose parent resource (the
// cluster, which the fresh protect check reads) carries the scope's protect
// tag, so every grant in the scope is denied PROTECTED_TERRAFORM.
type ParentFinding struct {
	ScopeKey    string
	ByDesign    bool // protected_by_design: the operator accepted it
	Requestable bool // allowed_catalogs is non-empty: catalog entries can be requested in this scope
}

// Fail reports that a requestable scope that can never grant is a real misconfiguration,
// even when marked protected_by_design.
func (f ParentFinding) Fail() bool { return f.Requestable }

// Warn reports a protected scope where but nothing is requestable, unless marked by design.
func (f ParentFinding) Warn() bool { return !f.Requestable && !f.ByDesign }

// Gauge is the leasegate_scope_parent_protected value (0 when by design).
func (f ParentFinding) Gauge() float64 {
	if f.ByDesign {
		return 0
	}
	return 1
}

// ParentProtected lists the parent-protected approved eks scopes.
func ParentProtected(ctx context.Context, q *db.Queries) ([]ParentFinding, error) {
	rows, err := q.EKSScopeParentProtection(ctx)
	if err != nil {
		return nil, err
	}
	var out []ParentFinding
	for _, r := range rows {
		if r.ParentProtected {
			out = append(out, ParentFinding{ScopeKey: r.ScopeKey, ByDesign: r.ProtectedByDesign, Requestable: r.Requestable})
		}
	}
	return out, nil
}
