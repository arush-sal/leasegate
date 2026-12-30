package jobs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// Discovery (ADR-0012) upserts every discovered resource and edge and, for each non-edge resource, the tag
// observation (tag_protected, tag_evidence, observed_at), and stores the provider's review metadata
// (resources.metadata, plus "scope"). It never writes admin_selection. A resource that stops being discovered
// keeps its old observed_at, so the guard TTL turns it stale and every mutation on it fails closed.
//
// A scope is read in chunks (providers.Provider.Discover pages): each chunk is committed in its own
// transaction together with the scope's cursor (scope_discovery), so a large scope makes progress across job
// runs within the global job timeout. A full pass is every chunk to the end of the provider's listings.

var errSelectorChanged = errors.New("the scope's protect tag changed during discovery; evidence discarded, the pass restarts")

// maxDiscoveryError bounds the stored last_error.
const maxDiscoveryError = 1000

// DiscoverTick is the periodic discovery tick: it records GitHub App installations as pending org scopes
// (githubInstallations), then enqueues one discover_one_scope job per approved scope (uniqueness skips a scope
// whose job is still queued or running), so scopes are discovered, fail and retry independently.
func (w *Worker) DiscoverTick(ctx context.Context, c *river.Client[pgx.Tx]) error {
	var errs []error
	if err := w.githubInstallations(ctx); err != nil {
		errs = append(errs, fmt.Errorf("discover github installations: %w", err))
	}
	scopes, err := w.q().ApprovedScopes(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	if len(scopes) > 0 {
		params := make([]river.InsertManyParams, 0, len(scopes))
		for _, s := range scopes {
			params = append(params, river.InsertManyParams{Args: DiscoverScopeArgs{ScopeID: s.ID}})
		}
		if _, err := c.InsertMany(ctx, params); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// DiscoverScope runs chunks of the scope's current discovery pass until the pass completes or a chunk ends past
// the discovery budget; then it snoozes (immediately available again, no attempt used) and the next run
// continues from the persisted cursor. A failed chunk is recorded on the scope and retried with backoff.
func (w *Worker) DiscoverScope(ctx context.Context, scopeID uuid.UUID) error {
	deadline := time.Now().Add(w.discoveryBudget())
	for {
		done, err := w.discoverChunk(ctx, scopeID)
		if err != nil || done {
			return err
		}
		if !time.Now().Before(deadline) {
			return river.JobSnooze(0)
		}
	}
}

// Discover synchronously records GitHub App installations, then finishes the current discovery pass of every
// approved scope (every chunk, no budget): for tests, dev fakes and tools; the worker uses DiscoverTick.
// Scopes fail independently; errors are joined.
func (w *Worker) Discover(ctx context.Context) error {
	var errs []error
	if err := w.githubInstallations(ctx); err != nil {
		errs = append(errs, fmt.Errorf("discover github installations: %w", err))
	}
	scopes, err := w.q().ApprovedScopes(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, s := range scopes {
		for {
			done, err := w.discoverChunk(ctx, s.ID)
			if err != nil {
				errs = append(errs, fmt.Errorf("discover %s/%s: %w", s.Provider, s.ScopeKey, err))
			}
			if err != nil || done {
				break
			}
		}
	}
	return errors.Join(errs...)
}

func (w *Worker) discoveryBudget() time.Duration {
	switch {
	case w.DiscoveryBudget > 0:
		return w.DiscoveryBudget
	case w.JobTimeout > 0:
		return w.JobTimeout * 2 / 3
	}
	return 40 * time.Second
}

func sameSelector(k1, v1, k2, v2 *string) bool {
	return k1 != nil && v1 != nil && k2 != nil && v2 != nil && *k1 == *k2 && *v1 == *v2
}

// discoverChunk reads and commits the next chunk of the scope's pass and reports whether the pass is complete
// (also when there is nothing to discover: the scope is gone or no longer approved).
func (w *Worker) discoverChunk(ctx context.Context, scopeID uuid.UUID) (bool, error) {
	s, err := w.q().GetScope(ctx, scopeID)
	if noRows(err) || (err == nil && s.Status != "approved") {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	d, err := w.q().ScopeDiscovery(ctx, scopeID)
	if err != nil && !noRows(err) {
		return false, err
	}
	cursor := d.Cursor
	if cursor != "" && !sameSelector(d.PassProtectTagKey, d.PassProtectTagValue, s.ProtectTagKey, s.ProtectTagValue) {
		cursor = "" // the protect tag changed since the pass started: earlier chunks used the old one
	}
	rs, next, err := w.discoverRead(ctx, s, cursor)
	if err != nil {
		// A cursor the provider refuses (expired page token, listing gone) restarts the pass.
		w.discoveryFailed(ctx, s, errors.Is(err, providers.ErrPermanent), err)
		return false, err
	}
	changed := false
	err = w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		// The selector may have changed while the provider was read (the change marks evidence stale under the
		// same row lock): never write evidence computed with the old one; restart the pass instead.
		cur, err := q.ScopeByKeyForUpdate(ctx, db.ScopeByKeyForUpdateParams{Provider: s.Provider, ScopeKey: s.ScopeKey})
		if err != nil {
			return err
		}
		now := w.now()
		if !sameSelector(s.ProtectTagKey, s.ProtectTagValue, cur.ProtectTagKey, cur.ProtectTagValue) {
			changed = true // commit the restart, not the evidence
			d.Cursor, d.LastError, d.LastErrorAt = "", ptr(errSelectorChanged.Error()), &now
			return saveDiscovery(ctx, q, d, scopeID)
		}
		if err := w.upsertDiscovered(ctx, q, s, rs, now); err != nil {
			return err
		}
		if cursor == "" {
			d.LastPassStartedAt, d.PassProtectTagKey, d.PassProtectTagValue = &now, s.ProtectTagKey, s.ProtectTagValue
		}
		if next == "" {
			d.LastPassCompletedAt = &now
		}
		d.Cursor, d.LastError = next, nil
		return saveDiscovery(ctx, q, d, scopeID)
	})
	switch {
	case err != nil:
		w.discoveryFailed(ctx, s, false, err)
		return false, err
	case changed:
		w.log().Warn("discovery pass restarted", "provider", s.Provider, "scope", s.ScopeKey, "error", errSelectorChanged)
		return false, errSelectorChanged
	}
	return next == "", nil
}

// discoverRead reads one chunk from the scope's provider. A cursor returned unchanged would never end the pass.
func (w *Worker) discoverRead(ctx context.Context, s db.ApprovedProviderScope, cursor string) ([]providers.Resource, string, error) {
	p := w.Providers[domain.ProviderKind(s.Provider)]
	if p == nil {
		return nil, "", errNoProvider
	}
	if s.ProtectTagKey == nil || s.ProtectTagValue == nil { // CHECKed for approved scopes; fail closed anyway
		return nil, "", errors.New("approved scope has no protect tag")
	}
	rs, next, err := p.Discover(ctx, providers.Scope{Provider: domain.ProviderKind(s.Provider), ScopeKey: s.ScopeKey}, cursor)
	if err == nil && next != "" && next == cursor {
		err = fmt.Errorf("%w: the provider returned the same discovery cursor", providers.ErrPermanent)
	}
	return rs, next, err
}

func saveDiscovery(ctx context.Context, q *db.Queries, d db.ScopeDiscovery, scopeID uuid.UUID) error {
	return q.SaveScopeDiscovery(ctx, db.SaveScopeDiscoveryParams{ScopeID: scopeID, Cursor: d.Cursor,
		PassProtectTagKey: d.PassProtectTagKey, PassProtectTagValue: d.PassProtectTagValue, LastPassStartedAt: d.LastPassStartedAt,
		LastPassCompletedAt: d.LastPassCompletedAt, LastError: d.LastError, LastErrorAt: d.LastErrorAt})
}

// discoveryFailed records a failed chunk on the scope (restart: the pass starts over), best effort: the job
// error is what River retries on, and the context may already be past the job timeout.
func (w *Worker) discoveryFailed(ctx context.Context, s db.ApprovedProviderScope, restart bool, cause error) {
	w.log().Warn("discovery chunk failed", "provider", s.Provider, "scope", s.ScopeKey, "error", cause)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	msg := cause.Error()
	if len(msg) > maxDiscoveryError {
		msg = msg[:maxDiscoveryError]
	}
	err := w.Store.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		if _, err := q.ScopeByKeyForUpdate(ctx, db.ScopeByKeyForUpdateParams{Provider: s.Provider, ScopeKey: s.ScopeKey}); err != nil {
			return err
		}
		d, err := q.ScopeDiscovery(ctx, s.ID)
		if err != nil && !noRows(err) {
			return err
		}
		now := w.now()
		d.LastError, d.LastErrorAt = &msg, &now
		if restart {
			d.Cursor = ""
		}
		return saveDiscovery(ctx, q, d, s.ID)
	})
	if err != nil {
		w.log().Error("record discovery failure", "provider", s.Provider, "scope", s.ScopeKey, "error", err)
	}
}

func (w *Worker) upsertDiscovered(ctx context.Context, q *db.Queries, s db.ApprovedProviderScope, rs []providers.Resource, now time.Time) error {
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
}
