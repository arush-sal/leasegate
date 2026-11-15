package jobs

import (
	"context"
	"time"
)

// Run is the `leasegate worker` loop: River (jobs + periodic reconcile and
// discovery), the River-independent overdue detector and the outbox
// dispatcher. It blocks until ctx is done, then stops River gracefully.
func Run(ctx context.Context, w *Worker, d *Dispatcher, overdueEvery, outboxPoll time.Duration) error {
	c, err := w.NewClient()
	if err != nil {
		return err
	}
	if err := c.Start(ctx); err != nil {
		return err
	}
	go func() {
		_ = w.RunOverdueDetector(ctx, overdueEvery, nil, func(err error) { w.log().Error("overdue detector", "error", err) })
	}()
	go d.Run(ctx, outboxPoll)
	<-ctx.Done()
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return c.Stop(stopCtx)
}
