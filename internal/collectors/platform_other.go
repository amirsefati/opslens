//go:build !linux

package collectors

import (
	"context"
	"errors"
	"log/slog"
)

type unsupported struct{}

func (unsupported) Name() string { return "unsupported-platform" }
func (unsupported) Run(context.Context, chan<- Observation) error {
	return errors.New("OpsLens agent requires Linux")
}
func PlatformSources(_ *slog.Logger, _ string) []Source { return []Source{unsupported{}} }
