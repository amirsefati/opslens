//go:build linux

package collectors

import (
	"log/slog"
	"path/filepath"
)

func PlatformSources(log *slog.Logger, stateDir string) []Source {
	return []Source{newEBPFSource(log), newProcessSource(log), newSSHSource(log, filepath.Join(stateDir, "journal.cursor")), newNetworkSource(log), newDNSSource(log)}
}
