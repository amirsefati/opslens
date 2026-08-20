package main

import (
	"context"
	"flag"
	"github.com/opslens/opslens/internal/agent"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	configPath := flag.String("config", "/etc/opslens/agent.json", "agent configuration file")
	debug := flag.Bool("debug", false, "enable debug logs")
	flag.Parse()
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		log.Error("load config", "error", err)
		os.Exit(1)
	}
	a, err := agent.New(cfg, log)
	if err != nil {
		log.Error("initialize agent", "error", err)
		os.Exit(1)
	}
	defer a.Close()
	if cfg.EnrollmentToken != "" {
		cfg.EnrollmentToken = ""
		if err := agent.SaveConfig(*configPath, cfg); err != nil {
			log.Warn("could not clear enrollment token", "error", err)
		}
	}
	log.Info("agent ready", "identity", a.Info())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = a.Run(ctx); err != nil {
		log.Error("agent stopped", "error", err)
		os.Exit(1)
	}
}
