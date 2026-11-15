package channels

import (
	"context"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// ReplayQueries is part of the channels package API.
type ReplayQueries interface {
	ClaimChannelReplay(context.Context, db.ClaimChannelReplayParams) (int64, error)
}

// ReplayStore is part of the channels package API.
type ReplayStore struct{ Queries ReplayQueries }

// Claim is part of the channels package API.
func (s ReplayStore) Claim(ctx context.Context, c, d string) (bool, error) {
	n, err := s.Queries.ClaimChannelReplay(ctx, db.ClaimChannelReplayParams{Channel: c, Digest: d})
	return n == 1, err
}
