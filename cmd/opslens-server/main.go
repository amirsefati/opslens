package main

import (
	"context"
	"flag"
	"github.com/opslens/opslens/internal/server"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	var cfg server.Config
	flag.StringVar(&cfg.Listen, "listen", "127.0.0.1:8443", "HTTPS address; bind only to localhost or a VPN address")
	flag.StringVar(&cfg.DataDir, "data-dir", "./data", "CA and certificate directory")
	flag.StringVar(&cfg.DBPath, "db", "", "SQLite database path")
	flag.DurationVar(&cfg.Retention, "retention", 30*24*time.Hour, "event retention period")
	flag.StringVar(&cfg.Notifier, "notifier", "log", "notifier implementation: log or noop")
	flag.StringVar(&cfg.RulesPath, "rules", "", "custom YAML rules file (defaults to embedded rules)")
	flag.BoolVar(&cfg.AllowWildcard, "allow-wildcard-bind", false, "allow binding the unauthenticated dashboard to 0.0.0.0 or ::")
	debug := flag.Bool("debug", false, "enable debug logs")
	flag.Parse()
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(cfg.DataDir, "opslens.db")
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		slog.Error("create data directory", "error", err)
		os.Exit(1)
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	s, err := server.New(cfg, log)
	if err != nil {
		log.Error("initialize server", "error", err)
		os.Exit(1)
	}
	defer s.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = s.Run(ctx); err != nil {
		log.Error("server stopped", "error", err)
		os.Exit(1)
	}
}
