package channels

import (
	"context"
	"crypto/rand"
	"errors"
	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/channels/channelhttp"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"regexp"
	"time"
)

var slackID = regexp.MustCompile(`^T[A-Z0-9]+:[UW][A-Z0-9]+$`)

// ValidSlackID is part of the channels package API.
func ValidSlackID(id string) bool { return len(id) <= 200 && slackID.MatchString(id) }

// IssueLink is part of the channels package API.
func IssueLink(ctx context.Context, q *db.Queries, id uuid.UUID, now time.Time) (string, time.Time, error) {
	code := rand.Text()
	expires := now.Add(10 * time.Minute)
	err := q.CreateChannelLinkCode(ctx, db.CreateChannelLinkCodeParams{CodeHash: channelhttp.Digest([]byte(code)), IdentityID: id, ExpiresAt: expires})
	if err != nil {
		return "", time.Time{}, err
	}
	return code, expires, nil
}

// ConsumeLink is part of the channels package API.
func ConsumeLink(ctx context.Context, store *postgres.Store, external, code string, now time.Time) error {
	if !ValidSlackID(external) || len(code) != 26 {
		return ErrUnlinked
	}
	return store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		id, err := q.ConsumeChannelLinkCode(ctx, db.ConsumeChannelLinkCodeParams{CodeHash: channelhttp.Digest([]byte(code)), ExpiresAt: now})
		if err != nil {
			return err
		}
		ident, err := q.ChannelLinkIdentityForUpdate(ctx, id)
		if err != nil {
			return err
		}
		if ident.Status != "active" {
			return ErrUnlinked
		}
		m, err := q.InsertActiveMapping(ctx, db.InsertActiveMappingParams{IdentityID: id, Provider: "slack", PrincipalID: external, VerificationMethod: "portal_link_code", ProofAt: &now})
		if err != nil {
			return errors.New("channel: mapping unavailable")
		}
		_, err = audit.Append(ctx, q, audit.Event{EntityType: "identity_mapping", EntityID: m.ID, Action: "identity_mapping.created", ActorID: &id, ActorKind: domain.ActorUser, Origin: audit.OriginSlack, OccurredAt: now, After: map[string]any{"identity_id": id, "provider": "slack", "principal_id": external, "verification_method": "portal_link_code"}})
		return err
	})
}
