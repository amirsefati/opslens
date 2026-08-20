package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/opslens/opslens/internal/collectors"
	"github.com/opslens/opslens/internal/model"
	"github.com/opslens/opslens/internal/securechain"
)

type Agent struct {
	cfg       Config
	id        identity
	key       ed25519.PrivateKey
	spool     *Spool
	client    *http.Client
	log       *slog.Logger
	redactors []*regexp.Regexp
	dropped   atomic.Uint64
}

func New(cfg Config, log *slog.Logger) (*Agent, error) {
	id, key, err := EnsureIdentity(cfg)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return nil, err
	}
	spool, err := OpenSpool(filepath.Join(cfg.StateDir, "spool.db"), cfg.SpoolMaxBytes)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(cfg.StateDir, "agent.crt"), filepath.Join(cfg.StateDir, "agent.key"))
	if err != nil {
		spool.Close()
		return nil, err
	}
	pool, err := loadCAPool(cfg.CACert)
	if err != nil {
		spool.Close()
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cert}}, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second}}
	a := &Agent{cfg: cfg, id: id, key: key, spool: spool, client: client, log: log}
	patterns := append([]string{`(?i)(password|passwd|token|secret|api[_-]?key)=\S+`, `(?i)(--password|--token|--secret)\s+\S+`}, cfg.RedactPatterns...)
	for _, pattern := range patterns {
		if r, compileErr := regexp.Compile(pattern); compileErr == nil {
			a.redactors = append(a.redactors, r)
		}
	}
	return a, nil
}

func (a *Agent) Close() error { return a.spool.Close() }

func (a *Agent) Run(ctx context.Context) error {
	observations := make(chan collectors.Observation, 2048)
	sources := collectors.PlatformSources(a.log, a.cfg.StateDir)
	for _, source := range sources {
		source := source
		go func() {
			if err := source.Run(ctx, observations); err != nil && !errors.Is(err, context.Canceled) {
				a.log.Error("collector stopped", "source", source.Name(), "error", err)
			}
		}()
	}
	go a.sender(ctx)
	a.enqueueHealth(ctx, sources)
	health := time.NewTicker(30 * time.Second)
	defer health.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case observation := <-observations:
			a.enqueue(ctx, observation)
		case <-health.C:
			a.enqueueHealth(ctx, sources)
		}
	}
}

func (a *Agent) enqueue(ctx context.Context, observation collectors.Observation) {
	sequence, previous, err := a.spool.State(ctx)
	if err != nil {
		a.log.Error("read spool state", "error", err)
		return
	}
	raw, err := json.Marshal(a.redact(observation.Payload))
	if err != nil {
		return
	}
	event := model.Event{SchemaVersion: model.SchemaVersion, ID: uuid.NewString(), HostID: a.id.HostID, Sequence: sequence + 1, ObservedAt: observation.At.UTC(), Kind: observation.Kind, Payload: raw}
	if err = securechain.Seal(&event, previous, a.key); err != nil {
		return
	}
	ok, err := a.spool.Append(ctx, event, observation.Priority)
	if err != nil {
		a.log.Error("append spool", "error", err)
	} else if !ok {
		a.dropped.Add(1)
	}
}

func (a *Agent) redact(value any) any {
	p, ok := value.(model.ProcessEvent)
	if !ok {
		return value
	}
	for i, arg := range p.Command {
		for _, r := range a.redactors {
			arg = r.ReplaceAllString(arg, "$1=[REDACTED]")
		}
		if len(arg) > 2048 {
			arg = arg[:2048] + "…"
		}
		p.Command[i] = arg
	}
	return p
}

func (a *Agent) sender(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.FlushInterval)
	defer ticker.Stop()
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			events, err := a.spool.Batch(ctx, a.cfg.BatchSize)
			if err != nil || len(events) == 0 {
				continue
			}
			body, _ := json.Marshal(model.Batch{Events: events})
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.ServerURL+"/api/v1/ingest", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := a.client.Do(req)
			if err != nil {
				a.log.Warn("ingest unavailable", "error", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff < 30*time.Second {
					backoff *= 2
				}
				continue
			}
			var result struct {
				LastSequence uint64 `json:"last_sequence"`
			}
			decodeErr := json.NewDecoder(resp.Body).Decode(&result)
			resp.Body.Close()
			if resp.StatusCode != http.StatusAccepted || decodeErr != nil {
				a.log.Error("ingest rejected", "status", resp.StatusCode)
				continue
			}
			_ = a.spool.Ack(ctx, result.LastSequence)
			backoff = time.Second
		}
	}
}

func (a *Agent) enqueueHealth(ctx context.Context, sources []collectors.Source) {
	size, _ := a.spool.Bytes(ctx)
	capabilities := make([]string, 0, len(sources))
	ebpfEnabled := false
	for _, source := range sources {
		capabilities = append(capabilities, source.Name())
		if strings.HasPrefix(source.Name(), "ebpf") {
			if monitored, ok := source.(collectors.HealthSource); ok {
				ebpfEnabled = monitored.Healthy()
			}
		}
	}
	status, message := "healthy", "all configured collectors running"
	if !ebpfEnabled {
		status, message = "degraded", "eBPF unavailable; polling collectors remain active"
	}
	health := model.HealthEvent{Status: status, EBPF: ebpfEnabled, SpoolBytes: size, Dropped: a.dropped.Load(), Capabilities: capabilities, Message: message}
	a.enqueue(ctx, collectors.Observation{Kind: model.EventHostHealth, At: time.Now(), Payload: health, Priority: 3})
}

func (a *Agent) Info() string { return fmt.Sprintf("%s (%s)", a.cfg.HostName, a.id.HostID) }
