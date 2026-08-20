package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/opslens/opslens/internal/model"
	"github.com/opslens/opslens/internal/notifier"
	"github.com/opslens/opslens/internal/pki"
	"github.com/opslens/opslens/internal/rules"
	"github.com/opslens/opslens/internal/securechain"
	"github.com/opslens/opslens/internal/store"
	webui "github.com/opslens/opslens/internal/web"
)

type Config struct {
	Listen, DataDir, DBPath, Notifier, RulesPath string
	AllowWildcard                                bool
	Retention                                    time.Duration
}
type Server struct {
	cfg   Config
	store *store.Store
	rules *rules.Engine
	ca    *pki.Authority
	hub   *Hub
	log   *slog.Logger
	http  *http.Server
}

func New(cfg Config, log *slog.Logger) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8443"
	}
	if cfg.Retention == 0 {
		cfg.Retention = 30 * 24 * time.Hour
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, err
	}
	ca, cert, key, err := pki.Ensure(cfg.DataDir)
	if err != nil {
		st.Close()
		return nil, err
	}
	if host, _, splitErr := net.SplitHostPort(cfg.Listen); splitErr != nil {
		st.Close()
		return nil, fmt.Errorf("invalid listen address: %w", splitErr)
	} else if (host == "0.0.0.0" || host == "::" || host == "") && !cfg.AllowWildcard {
		st.Close()
		return nil, errors.New("wildcard dashboard bind refused; use a localhost/VPN address or explicitly allow it")
	}
	engine, err := rules.Load(cfg.RulesPath)
	if err != nil {
		st.Close()
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate)
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	s := &Server{cfg: cfg, store: st, rules: engine, ca: ca, hub: NewHub(), log: log}
	s.http = &http.Server{Addr: cfg.Listen, Handler: s.routes(), TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
	s.http.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelError)
	_ = cert
	_ = key
	return s, nil
}
func (s *Server) Run(ctx context.Context) error {
	_, cert, key, err := pki.Ensure(s.cfg.DataDir)
	if err != nil {
		return err
	}
	go s.maintenance(ctx)
	var n notifier.Notifier = notifier.NoopNotifier{}
	if s.cfg.Notifier == "log" {
		n = notifier.LogNotifier{Log: s.log}
	}
	go notifier.RunOutbox(ctx, s.store, n)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.http.Shutdown(shutdownCtx)
	}()
	s.log.Info("server listening", "address", s.cfg.Listen)
	err = s.http.ListenAndServeTLS(cert, key)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func (s *Server) Close() error { return s.store.Close() }
func (s *Server) maintenance(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n, err := s.store.Purge(ctx, time.Now().Add(-s.cfg.Retention))
			if err != nil {
				s.log.Error("retention purge failed", "error", err)
			} else if n > 0 {
				s.log.Info("expired events purged", "count", n)
			}
		}
	}
}

func (s *Server) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /api/v1/enroll", s.enroll)
	m.HandleFunc("POST /api/v1/ingest", s.requireAgent(s.ingest))
	m.HandleFunc("GET /api/v1/overview", s.overview)
	m.HandleFunc("GET /api/v1/hosts", s.hosts)
	m.HandleFunc("GET /api/v1/events", s.events)
	m.HandleFunc("GET /api/v1/ssh", s.kindEvents(model.EventSSH))
	m.HandleFunc("GET /api/v1/network", s.kindEvents(model.EventNetwork))
	m.HandleFunc("GET /api/v1/processes", s.kindEvents(model.EventProcessExec))
	m.HandleFunc("GET /api/v1/detections", s.detections)
	m.HandleFunc("PATCH /api/v1/detections/{id}", s.updateDetection)
	m.HandleFunc("GET /api/v1/identities", s.identities)
	m.HandleFunc("PUT /api/v1/identities/{ip}", s.upsertIdentity)
	m.HandleFunc("GET /api/v1/events/stream", s.stream)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	m.Handle("/", webui.Handler())
	return logging(s.log, secureHeaders(m))
}

type enrollRequest struct {
	Token            string `json:"token"`
	HostName         string `json:"host_name"`
	CSRPEM           string `json:"csr_pem"`
	SigningPublicKey string `json:"signing_public_key"`
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var req enrollRequest
	if err := decodeJSON(r, &req); err != nil {
		problem(w, 400, err.Error())
		return
	}
	pub, err := base64.StdEncoding.DecodeString(req.SigningPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		problem(w, 400, "invalid signing public key")
		return
	}
	if strings.TrimSpace(req.HostName) == "" {
		problem(w, 400, "host_name is required")
		return
	}
	hostID := randomID()
	cert, serial, err := s.ca.SignAgentCSR([]byte(req.CSRPEM), hostID)
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	if err = s.store.ConsumeEnrollmentToken(r.Context(), req.Token); err != nil {
		problem(w, 403, err.Error())
		return
	}
	if err = s.store.AddAgent(r.Context(), store.AgentRecord{ID: hostID, Name: req.HostName, PublicKey: req.SigningPublicKey, IntegrityOK: true}, serial); err != nil {
		problem(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]string{"host_id": hostID, "certificate_pem": string(cert), "ca_pem": string(s.ca.CertPEM)})
}

func (s *Server) requireAgent(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			problem(w, 401, "agent certificate required")
			return
		}
		id := r.TLS.PeerCertificates[0].Subject.CommonName
		if id == "" {
			problem(w, 401, "invalid agent certificate")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), agentKey{}, id))
		next(w, r)
	}
}

type agentKey struct{}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	hostID := r.Context().Value(agentKey{}).(string)
	var batch model.Batch
	if err := decodeJSON(r, &batch); err != nil {
		problem(w, 400, err.Error())
		return
	}
	if len(batch.Events) == 0 || len(batch.Events) > 1000 {
		problem(w, 400, "batch must contain 1..1000 events")
		return
	}
	a, err := s.store.Agent(r.Context(), hostID)
	if err != nil {
		problem(w, 403, "unknown agent")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(a.PublicKey)
	if err != nil {
		problem(w, 500, "invalid stored public key")
		return
	}
	expectedSeq := a.LastSequence + 1
	previous := a.LastHash
	lastIncoming := batch.Events[len(batch.Events)-1]
	if batch.Events[0].Sequence <= a.LastSequence {
		storedHash, replayErr := s.store.EventHash(r.Context(), hostID, lastIncoming.Sequence)
		if replayErr == nil && storedHash == lastIncoming.Hash {
			writeJSON(w, http.StatusAccepted, map[string]any{"accepted": 0, "replayed": len(batch.Events), "last_sequence": lastIncoming.Sequence, "last_hash": lastIncoming.Hash})
			return
		}
		problem(w, http.StatusConflict, "replayed sequence does not match stored chain")
		return
	}
	for _, ev := range batch.Events {
		if ev.HostID != hostID || ev.SchemaVersion != model.SchemaVersion {
			problem(w, 400, "host or schema mismatch")
			return
		}
		if ev.Sequence != expectedSeq || ev.PreviousHash != previous {
			note := fmt.Sprintf("expected sequence %d and previous hash %s", expectedSeq, previous)
			s.store.MarkIntegrityFailure(r.Context(), hostID, note)
			problem(w, 409, note)
			return
		}
		if err := securechain.Verify(ev, ed25519.PublicKey(pub)); err != nil {
			s.store.MarkIntegrityFailure(r.Context(), hostID, err.Error())
			problem(w, 400, err.Error())
			return
		}
		expectedSeq++
		previous = ev.Hash
	}
	if err = s.store.InsertEvents(r.Context(), hostID, batch.Events); err != nil {
		problem(w, 409, err.Error())
		return
	}
	for _, ev := range batch.Events {
		for _, d := range s.rules.Evaluate(ev) {
			_ = s.store.InsertDetection(r.Context(), d)
			_ = s.store.Enqueue(r.Context(), "detection", d)
			s.hub.Publish(map[string]any{"type": "detection", "data": d})
		}
		s.hub.Publish(map[string]any{"type": "event", "data": ev})
	}
	writeJSON(w, 202, map[string]any{"accepted": len(batch.Events), "last_sequence": expectedSeq - 1, "last_hash": previous})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	x, err := s.store.Overview(r.Context())
	respond(w, x, err)
}
func (s *Server) hosts(w http.ResponseWriter, r *http.Request) {
	x, err := s.store.Hosts(r.Context())
	respond(w, x, err)
}
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	x, err := s.store.Events(r.Context(), store.EventQuery{Kind: q.Get("kind"), HostID: q.Get("host_id"), Search: q.Get("q"), Limit: intQuery(q.Get("limit"), 100), Offset: intQuery(q.Get("offset"), 0)})
	respond(w, x, err)
}
func (s *Server) kindEvents(kind model.EventKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		x, err := s.store.Events(r.Context(), store.EventQuery{Kind: string(kind), HostID: q.Get("host_id"), Search: q.Get("q"), Limit: intQuery(q.Get("limit"), 100), Offset: intQuery(q.Get("offset"), 0)})
		respond(w, x, err)
	}
}
func (s *Server) detections(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	x, err := s.store.Detections(r.Context(), q.Get("status"), q.Get("severity"), intQuery(q.Get("limit"), 100), intQuery(q.Get("offset"), 0))
	respond(w, x, err)
}
func (s *Server) updateDetection(w http.ResponseWriter, r *http.Request) {
	var x struct{ Status, Note string }
	if err := decodeJSON(r, &x); err != nil {
		problem(w, 400, err.Error())
		return
	}
	err := s.store.UpdateDetection(r.Context(), r.PathValue("id"), x.Status, x.Note)
	respond(w, map[string]bool{"updated": err == nil}, err)
}
func (s *Server) identities(w http.ResponseWriter, r *http.Request) {
	x, err := s.store.Identities(r.Context())
	respond(w, x, err)
}
func (s *Server) upsertIdentity(w http.ResponseWriter, r *http.Request) {
	var x model.IPIdentity
	if err := decodeJSON(r, &x); err != nil {
		problem(w, 400, err.Error())
		return
	}
	x.IP = r.PathValue("ip")
	if net.ParseIP(x.IP) == nil {
		problem(w, http.StatusBadRequest, "invalid IP address")
		return
	}
	err := s.store.UpsertIdentity(r.Context(), x)
	respond(w, x, err)
}
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	f, ok := w.(http.Flusher)
	if !ok {
		problem(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, unsubscribe := s.hub.Subscribe()
	defer unsubscribe()
	_, _ = fmt.Fprint(w, "event: ready\ndata: {}\n\n")
	f.Flush()
	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-ch:
			_, _ = fmt.Fprintf(w, "event: update\ndata: %s\n\n", b)
			f.Flush()
		case <-heartbeat.C:
			_, _ = fmt.Fprint(w, ": heartbeat\n\n")
			f.Flush()
		}
	}
}

func randomID() string { b := make([]byte, 16); _, _ = rand.Read(b); return hex.EncodeToString(b) }
func intQuery(v string, d int) int {
	n, err := strconv.Atoi(v)
	if err != nil {
		return d
	}
	return n
}
func decodeJSON(r *http.Request, v any) error {
	d := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	d.DisallowUnknownFields()
	return d.Decode(v)
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": http.StatusText(status), "message": msg, "status": status})
}
func respond(w http.ResponseWriter, v any, err error) {
	if err != nil {
		problem(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, v)
}
func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'")
		next.ServeHTTP(w, r)
	})
}
func logging(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			log.Debug("http request", "method", r.Method, "path", r.URL.Path, "duration", time.Since(start))
		}
	})
}
