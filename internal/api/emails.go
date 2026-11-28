package api

import (
	"context"

	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/google/uuid"
)

type identityEmailQuerier interface {
	IdentityEmailsByIDs(context.Context, []uuid.UUID) ([]db.IdentityEmailsByIDsRow, error)
}

// enrichIdentityEmails resolves only identities referenced by authorized read
// results. Snapshot views stay free of emails because writes never call it.
func enrichIdentityEmails(ctx context.Context, q identityEmailQuerier, requests []requestView, grants []grantView, events []auditView) error {
	ids := make([]uuid.UUID, 0)
	seen := make(map[uuid.UUID]bool)
	add := func(id uuid.UUID) {
		if id != uuid.Nil && !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	for _, r := range requests {
		add(r.RequesterID)
		add(r.BeneficiaryID)
		if r.Approval != nil {
			add(r.Approval.ApproverID)
		}
	}
	for _, g := range grants {
		if g.EarlyRevokedBy != nil {
			add(*g.EarlyRevokedBy)
		}
	}
	for _, e := range events {
		if e.ActorID != nil {
			add(*e.ActorID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := q.IdentityEmailsByIDs(ctx, ids)
	if err != nil {
		return err
	}
	emails := make(map[uuid.UUID]string, len(rows))
	for _, row := range rows {
		emails[row.ID] = row.Email
	}
	for i := range requests {
		requests[i].RequesterEmail = emails[requests[i].RequesterID]
		requests[i].BeneficiaryEmail = emails[requests[i].BeneficiaryID]
		if a := requests[i].Approval; a != nil {
			a.ApproverEmail = emails[a.ApproverID]
		}
	}
	for i := range grants {
		if id := grants[i].EarlyRevokedBy; id != nil {
			grants[i].EarlyRevokedByEmail = emails[*id]
		}
	}
	for i := range events {
		if id := events[i].ActorID; id != nil {
			events[i].ActorEmail = emails[*id]
		}
	}
	return nil
}
