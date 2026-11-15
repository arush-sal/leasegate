package jobs

import (
	"context"

	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

// ApplyStep runs one PROVISIONING step on g exactly as the caller read it
// (possibly stale), the way Provision's loop does.
func (w *Worker) ApplyStep(ctx context.Context, g db.Grant) error { return w.apply(ctx, g) }
