package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/opslens/opslens/internal/model"
	"github.com/opslens/opslens/internal/securechain"
)

type Store struct{ db *sql.DB }

type AgentRecord struct {
	ID, Name, PublicKey, LastHash string
	LastSequence                  uint64
	IntegrityOK                   bool
}

func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_pragma=auto_vacuum(INCREMENTAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS agents(
 id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL, cert_serial TEXT NOT NULL UNIQUE,
 created_at TEXT NOT NULL, last_seen TEXT, last_sequence INTEGER NOT NULL DEFAULT 0,
 last_hash TEXT NOT NULL DEFAULT '', integrity_ok INTEGER NOT NULL DEFAULT 1, integrity_note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS enrollment_tokens(
 token_hash TEXT PRIMARY KEY, label TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT
);
CREATE TABLE IF NOT EXISTS events(
 id TEXT PRIMARY KEY, host_id TEXT NOT NULL REFERENCES agents(id), sequence INTEGER NOT NULL,
 observed_at TEXT NOT NULL, received_at TEXT NOT NULL, kind TEXT NOT NULL, payload BLOB NOT NULL,
 previous_hash TEXT NOT NULL, hash TEXT NOT NULL, signature TEXT NOT NULL,
 UNIQUE(host_id, sequence), UNIQUE(host_id, hash)
);
CREATE INDEX IF NOT EXISTS idx_events_kind_time ON events(kind, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_host_time ON events(host_id, observed_at DESC);
CREATE TABLE IF NOT EXISTS ip_identities(
 ip TEXT PRIMARY KEY, alias TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
 trusted INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS detections(
 id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, host_id TEXT NOT NULL, event_id TEXT NOT NULL,
 title TEXT NOT NULL, severity TEXT NOT NULL, confidence INTEGER NOT NULL, mitre BLOB NOT NULL,
 evidence BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'open', note TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(rule_id,event_id)
);
CREATE INDEX IF NOT EXISTS idx_detections_status_time ON detections(status, created_at DESC);
CREATE TABLE IF NOT EXISTS outbox(
 id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL, payload BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
 next_attempt_at TEXT NOT NULL, delivered_at TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
INSERT OR IGNORE INTO schema_migrations(version) VALUES(1);`
	_, err := s.db.ExecContext(ctx, schema)
	return err
}

func (s *Store) CreateEnrollmentToken(ctx context.Context, label string, ttl time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	h := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO enrollment_tokens(token_hash,label,created_at,expires_at) VALUES(?,?,?,?)`, hex.EncodeToString(h[:]), label, now.Format(time.RFC3339Nano), now.Add(ttl).Format(time.RFC3339Nano))
	return token, err
}

func (s *Store) ConsumeEnrollmentToken(ctx context.Context, token string) error {
	h := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `UPDATE enrollment_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?`, now.Format(time.RFC3339Nano), hex.EncodeToString(h[:]), now.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return errors.New("invalid, expired, or already used enrollment token")
	}
	return nil
}

func (s *Store) AddAgent(ctx context.Context, a AgentRecord, serial string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO agents(id,name,public_key,cert_serial,created_at) VALUES(?,?,?,?,?)`, a.ID, a.Name, a.PublicKey, serial, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) Agent(ctx context.Context, id string) (AgentRecord, error) {
	var a AgentRecord
	var ok int
	err := s.db.QueryRowContext(ctx, `SELECT id,name,public_key,last_sequence,last_hash,integrity_ok FROM agents WHERE id=?`, id).Scan(&a.ID, &a.Name, &a.PublicKey, &a.LastSequence, &a.LastHash, &ok)
	a.IntegrityOK = ok == 1
	return a, err
}

func (s *Store) EventHash(ctx context.Context, hostID string, sequence uint64) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT hash FROM events WHERE host_id=? AND sequence=?`, hostID, sequence).Scan(&hash)
	return hash, err
}

func (s *Store) InsertEvents(ctx context.Context, hostID string, events []model.Event) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO events(id,host_id,sequence,observed_at,received_at,kind,payload,previous_hash,hash,signature) VALUES(?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	now := time.Now().UTC()
	for i := range events {
		events[i].ReceivedAt = now
		_, err = stmt.ExecContext(ctx, events[i].ID, hostID, events[i].Sequence, events[i].ObservedAt.UTC().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), events[i].Kind, []byte(events[i].Payload), events[i].PreviousHash, events[i].Hash, events[i].Signature)
		if err != nil {
			return err
		}
	}
	last := events[len(events)-1]
	_, err = tx.ExecContext(ctx, `UPDATE agents SET last_seen=?,last_sequence=?,last_hash=?,integrity_ok=1,integrity_note='' WHERE id=?`, now.Format(time.RFC3339Nano), last.Sequence, last.Hash, hostID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) MarkIntegrityFailure(ctx context.Context, hostID, note string) {
	_, _ = s.db.ExecContext(ctx, `UPDATE agents SET integrity_ok=0,integrity_note=? WHERE id=?`, note, hostID)
}

type EventQuery struct {
	Kind, HostID, Search string
	Limit, Offset        int
}

func (s *Store) Events(ctx context.Context, q EventQuery) (model.Page[model.Event], error) {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	where := []string{"1=1"}
	args := []any{}
	if q.Kind != "" {
		where = append(where, "kind=?")
		args = append(args, q.Kind)
	}
	if q.HostID != "" {
		where = append(where, "host_id=?")
		args = append(args, q.HostID)
	}
	if q.Search != "" {
		where = append(where, "CAST(payload AS TEXT) LIKE ?")
		args = append(args, "%"+q.Search+"%")
	}
	w := strings.Join(where, " AND ")
	var out model.Page[model.Event]
	out.Limit = q.Limit
	out.Offset = q.Offset
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM events WHERE "+w, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	args = append(args, q.Limit, q.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT id,host_id,sequence,observed_at,received_at,kind,payload,previous_hash,hash,signature FROM events WHERE `+w+` ORDER BY observed_at DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var e model.Event
		var observed, received string
		if err := rows.Scan(&e.ID, &e.HostID, &e.Sequence, &observed, &received, &e.Kind, &e.Payload, &e.PreviousHash, &e.Hash, &e.Signature); err != nil {
			return out, err
		}
		e.SchemaVersion = 1
		e.ObservedAt, _ = time.Parse(time.RFC3339Nano, observed)
		e.ReceivedAt, _ = time.Parse(time.RFC3339Nano, received)
		out.Items = append(out.Items, e)
	}
	return out, rows.Err()
}

func (s *Store) Hosts(ctx context.Context) ([]model.Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,COALESCE(last_seen,''),last_sequence,integrity_ok,integrity_note FROM agents ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Host
	for rows.Next() {
		var h model.Host
		var seen string
		var ok int
		if err := rows.Scan(&h.ID, &h.Name, &seen, &h.LastSequence, &ok, &h.IntegrityNote); err != nil {
			return nil, err
		}
		h.IntegrityOK = ok == 1
		h.LastSeen, _ = time.Parse(time.RFC3339Nano, seen)
		if time.Since(h.LastSeen) < 2*time.Minute {
			h.Status = "online"
		} else {
			h.Status = "offline"
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) UpsertIdentity(ctx context.Context, x model.IPIdentity) error {
	x.UpdatedAt = time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO ip_identities(ip,alias,owner,description,trusted,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET alias=excluded.alias,owner=excluded.owner,description=excluded.description,trusted=excluded.trusted,updated_at=excluded.updated_at`, x.IP, x.Alias, x.Owner, x.Description, x.Trusted, x.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *Store) Identities(ctx context.Context) ([]model.IPIdentity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ip,alias,owner,description,trusted,updated_at FROM ip_identities ORDER BY ip`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.IPIdentity
	for rows.Next() {
		var x model.IPIdentity
		var trusted int
		var updated string
		if err := rows.Scan(&x.IP, &x.Alias, &x.Owner, &x.Description, &trusted, &updated); err != nil {
			return nil, err
		}
		x.Trusted = trusted == 1
		x.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) InsertDetection(ctx context.Context, d model.Detection) error {
	mitre, _ := json.Marshal(d.MITRE)
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO detections(id,rule_id,host_id,event_id,title,severity,confidence,mitre,evidence,status,note,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, d.ID, d.RuleID, d.HostID, d.EventID, d.Title, d.Severity, d.Confidence, mitre, d.Evidence, d.Status, d.Note, d.CreatedAt.Format(time.RFC3339Nano), d.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *Store) Detections(ctx context.Context, status, severity string, limit, offset int) (model.Page[model.Detection], error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	where := []string{"1=1"}
	args := []any{}
	if status != "" {
		where = append(where, "status=?")
		args = append(args, status)
	}
	if severity != "" {
		where = append(where, "severity=?")
		args = append(args, severity)
	}
	w := strings.Join(where, " AND ")
	out := model.Page[model.Detection]{Limit: limit, Offset: offset}
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM detections WHERE "+w, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, `SELECT id,rule_id,host_id,event_id,title,severity,confidence,mitre,evidence,status,note,created_at,updated_at FROM detections WHERE `+w+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var d model.Detection
		var mitre []byte
		var created, updated string
		if err := rows.Scan(&d.ID, &d.RuleID, &d.HostID, &d.EventID, &d.Title, &d.Severity, &d.Confidence, &mitre, &d.Evidence, &d.Status, &d.Note, &created, &updated); err != nil {
			return out, err
		}
		_ = json.Unmarshal(mitre, &d.MITRE)
		d.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		d.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out.Items = append(out.Items, d)
	}
	return out, rows.Err()
}

func (s *Store) UpdateDetection(ctx context.Context, id, status, note string) error {
	if status != "open" && status != "acknowledged" && status != "resolved" {
		return errors.New("invalid status")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE detections SET status=?,note=?,updated_at=? WHERE id=?`, status, note, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) Enqueue(ctx context.Context, topic string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `INSERT INTO outbox(topic,payload,next_attempt_at,created_at) VALUES(?,?,?,?)`, topic, b, now, now)
	return err
}

type OutboxItem struct {
	ID       int64
	Topic    string
	Payload  []byte
	Attempts int
}

func (s *Store) PendingOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,topic,payload,attempts FROM outbox WHERE delivered_at IS NULL AND next_attempt_at<=? ORDER BY id LIMIT ?`, time.Now().UTC().Format(time.RFC3339Nano), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxItem
	for rows.Next() {
		var x OutboxItem
		if err := rows.Scan(&x.ID, &x.Topic, &x.Payload, &x.Attempts); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
func (s *Store) CompleteOutbox(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE outbox SET delivered_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}
func (s *Store) RetryOutbox(ctx context.Context, id int64, attempt int) error {
	delay := time.Duration(1<<min(attempt, 10)) * time.Second
	_, err := s.db.ExecContext(ctx, `UPDATE outbox SET attempts=?,next_attempt_at=? WHERE id=?`, attempt, time.Now().UTC().Add(delay).Format(time.RFC3339Nano), id)
	return err
}

func (s *Store) Purge(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE observed_at<?`, before.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, _ = s.db.ExecContext(ctx, `PRAGMA incremental_vacuum(200)`)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM outbox WHERE delivered_at IS NOT NULL AND delivered_at<?`, time.Now().UTC().Add(-7*24*time.Hour).Format(time.RFC3339Nano))
	return n, nil
}

func (s *Store) Overview(ctx context.Context) (map[string]any, error) {
	out := map[string]any{}
	since := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339Nano)
	type query struct {
		sql  string
		args []any
	}
	queries := map[string]query{
		"hosts":            {sql: "SELECT COUNT(*) FROM agents"},
		"events_24h":       {sql: "SELECT COUNT(*) FROM events WHERE observed_at>=?", args: []any{since}},
		"open_detections":  {sql: "SELECT COUNT(*) FROM detections WHERE status='open'"},
		"ssh_failures_24h": {sql: "SELECT COUNT(*) FROM events WHERE kind='ssh' AND observed_at>=? AND CAST(payload AS TEXT) LIKE '%\"action\":\"failed\"%'", args: []any{since}},
	}
	for k, q := range queries {
		var n int
		if err := s.db.QueryRowContext(ctx, q.sql, q.args...).Scan(&n); err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		out[k] = n
	}
	return out, nil
}

type IntegrityReport struct {
	HostID string `json:"host_id"`
	Events int    `json:"events"`
	Valid  bool   `json:"valid"`
	Error  string `json:"error,omitempty"`
}

func (s *Store) VerifyIntegrity(ctx context.Context) ([]IntegrityReport, error) {
	agents, err := s.db.QueryContext(ctx, `SELECT id,public_key,last_sequence,last_hash FROM agents ORDER BY id`)
	if err != nil {
		return nil, err
	}
	type agentCheckpoint struct {
		id, key, hash string
		sequence      uint64
	}
	var checkpoints []agentCheckpoint
	for agents.Next() {
		var checkpoint agentCheckpoint
		if err = agents.Scan(&checkpoint.id, &checkpoint.key, &checkpoint.sequence, &checkpoint.hash); err != nil {
			agents.Close()
			return nil, err
		}
		checkpoints = append(checkpoints, checkpoint)
	}
	if err = agents.Err(); err != nil {
		agents.Close()
		return nil, err
	}
	agents.Close()
	var reports []IntegrityReport
	for _, checkpoint := range checkpoints {
		pub, err := base64.StdEncoding.DecodeString(checkpoint.key)
		rep := IntegrityReport{HostID: checkpoint.id, Valid: true}
		if err != nil {
			rep.Valid = false
			rep.Error = "invalid public key"
			reports = append(reports, rep)
			continue
		}
		rows, err := s.db.QueryContext(ctx, `SELECT id,host_id,sequence,observed_at,received_at,kind,payload,previous_hash,hash,signature FROM events WHERE host_id=? ORDER BY sequence`, checkpoint.id)
		if err != nil {
			return nil, err
		}
		var seq uint64
		previous := ""
		first := true
		for rows.Next() {
			var e model.Event
			var observed, received string
			if err = rows.Scan(&e.ID, &e.HostID, &e.Sequence, &observed, &received, &e.Kind, &e.Payload, &e.PreviousHash, &e.Hash, &e.Signature); err != nil {
				rows.Close()
				return nil, err
			}
			e.SchemaVersion = 1
			e.ObservedAt, _ = time.Parse(time.RFC3339Nano, observed)
			e.ReceivedAt = time.Time{}
			rep.Events++
			if first {
				seq = e.Sequence - 1
				previous = e.PreviousHash
				first = false
			}
			if e.Sequence != seq+1 || e.PreviousHash != previous {
				rep.Valid = false
				rep.Error = fmt.Sprintf("chain gap at sequence %d", e.Sequence)
				break
			}
			if err = securechain.Verify(e, ed25519.PublicKey(pub)); err != nil {
				rep.Valid = false
				rep.Error = fmt.Sprintf("sequence %d: %v", e.Sequence, err)
				break
			}
			seq = e.Sequence
			previous = e.Hash
		}
		rows.Close()
		if rep.Valid && rep.Events > 0 && (seq != checkpoint.sequence || previous != checkpoint.hash) {
			rep.Valid = false
			rep.Error = "retained chain tail does not match agent checkpoint"
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
