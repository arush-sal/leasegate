package jobs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"

	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Discover first records GitHub App installations as pending org scopes
// (githubInstallations), then refreshes every approved scope (ADR-0012): it upserts discovered
// resources and edges and, for each non-edge resource, the tag observation
// (tag_protected, tag_evidence, observed_at), and stores the provider's
// review metadata (resources.metadata, plus "scope"). It never writes
// admin_selection. A resource that stops being discovered keeps its old
// observed_at, so the guard TTL turns it stale and every mutation on it fails
// closed. Scopes fail independently; errors are joined.
func (w *Worker) Discover(ctx context.Context) error {
	scopes, err := w.q().ApprovedScopes(ctx)
	if err != nil {
		return err
	}
	var errs []error
	if err := w.githubInstallations(ctx); err != nil {
		errs = append(errs, fmt.Errorf("discover github installations: %w", err))
	}
	for _, s := range scopes {
		if err := w.discoverScope(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("discover %s/%s: %w", s.Provider, s.ScopeKey, err))
		}
	}
	return errors.Join(errs...)
}

func (w *Worker) discoverScope(ctx context.Context, s db.ApprovedProviderScope) error {
	p := w.Providers[domain.ProviderKind(s.Provider)]
	if p == nil {
		return errNoProvider
	}
	if s.ProtectTagKey == nil || s.ProtectTagValue == nil { // CHECKed for approved scopes; fail closed anyway
		return errors.New("approved scope has no protect tag")
	}
	rs, err := providers.DiscoverAll(ctx, p, providers.Scope{Provider: domain.ProviderKind(s.Provider), ScopeKey: s.ScopeKey})
	if err != nil {
		return err
	}
	now := w.now()
	return w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		// The selector may have changed while the provider was read (the change marks evidence stale under
		// the same row lock): never write evidence computed with the old one.
		cur, err := q.ScopeByKeyForUpdate(ctx, db.ScopeByKeyForUpdateParams{Provider: s.Provider, ScopeKey: s.ScopeKey})
		if err != nil {
			return err
		}
		if cur.ProtectTagKey == nil || cur.ProtectTagValue == nil || *cur.ProtectTagKey != *s.ProtectTagKey || *cur.ProtectTagValue != *s.ProtectTagValue {
			return errors.New("the scope's protect tag changed during discovery; evidence discarded, the next discovery recomputes it")
		}
		for _, r := range rs {
			parents := r.ParentKeys
			if parents == nil {
				parents = []string{}
			}
			meta := maps.Clone(r.Metadata)
			if meta == nil {
				meta = map[string]string{}
			}
			meta["scope"] = s.ScopeKey
			row, err := q.UpsertResource(ctx, db.UpsertResourceParams{Provider: s.Provider, Key: r.Key, Kind: r.Kind,
				ParentKeys: parents, ProviderIds: jsonb(r.ProviderIDs), Metadata: jsonb(meta)})
			if err != nil {
				return fmt.Errorf("%s: %w", r.Key, err)
			}
			if r.Kind == "edge" {
				continue // edges inherit the worst class of their parents
			}
			v, ok := r.Tags[*s.ProtectTagKey]
			tagged := ok && v == *s.ProtectTagValue
			ev := jsonb(map[string]any{"scope": s.ScopeKey, "protect_tag": map[string]string{*s.ProtectTagKey: *s.ProtectTagValue},
				"tags": r.Tags, "tag_protected": tagged})
			if _, err := q.UpsertTagObservation(ctx, db.UpsertTagObservationParams{ResourceID: row.ID, Key: r.Key,
				TagProtected: tagged, TagEvidence: ev, ObservedAt: now,
				EvidenceDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(ev))}); err != nil {
				return fmt.Errorf("%s: %w", r.Key, err)
			}
		}
		return nil
	})
}
