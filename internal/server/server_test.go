package server

import (
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
)

func TestWildcardBindRequiresExplicitOptIn(t *testing.T) {
	dir := t.TempDir()
	_, err := New(Config{Listen: "0.0.0.0:8443", DataDir: dir, DBPath: filepath.Join(dir, "db.sqlite")}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("expected wildcard error, got %v", err)
	}
}
