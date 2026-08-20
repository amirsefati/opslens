package notifier

import (
	"context"
	"log/slog"
	"time"

	"github.com/opslens/opslens/internal/store"
)

type Notifier interface {
	Notify(context.Context, string, []byte) error
}
type LogNotifier struct{ Log *slog.Logger }

func (n LogNotifier) Notify(_ context.Context, topic string, payload []byte) error {
	n.Log.Info("notification", "topic", topic, "payload", string(payload))
	return nil
}

type NoopNotifier struct{}

func (NoopNotifier) Notify(context.Context, string, []byte) error { return nil }

func RunOutbox(ctx context.Context, s *store.Store, n Notifier) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-timeAfter():
			items, err := s.PendingOutbox(ctx, 50)
			if err != nil {
				continue
			}
			for _, x := range items {
				if err := n.Notify(ctx, x.Topic, x.Payload); err != nil {
					_ = s.RetryOutbox(ctx, x.ID, x.Attempts+1)
				} else {
					_ = s.CompleteOutbox(ctx, x.ID)
				}
			}
		}
	}
}

var timeAfter = func() <-chan time.Time { return time.After(2 * time.Second) }
