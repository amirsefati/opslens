package collectors

import (
	"context"
	"github.com/opslens/opslens/internal/model"
	"log/slog"
	"time"
)

type Observation struct {
	Kind     model.EventKind
	At       time.Time
	Payload  any
	Priority int
}
type Source interface {
	Name() string
	Run(context.Context, chan<- Observation) error
}
type HealthSource interface {
	Healthy() bool
}

func emit(ctx context.Context, out chan<- Observation, o Observation) bool {
	select {
	case out <- o:
		return true
	case <-ctx.Done():
		return false
	}
}

var _ = slog.Default
