package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/opslens/opslens/internal/model"
	_ "modernc.org/sqlite"
)

type Spool struct {
	db  *sql.DB
	max int64
}

func OpenSpool(path string, max int64) (*Spool, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS queue(sequence INTEGER PRIMARY KEY,event BLOB NOT NULL,priority INTEGER NOT NULL,size INTEGER NOT NULL,created_at TEXT NOT NULL);CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Spool{db: db, max: max}, nil
}
func (s *Spool) Close() error { return s.db.Close() }
func (s *Spool) State(ctx context.Context) (uint64, string, error) {
	var seqText, hash string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT value FROM meta WHERE key='sequence'),'0'),COALESCE((SELECT value FROM meta WHERE key='hash'),'')`).Scan(&seqText, &hash)
	if err != nil {
		return 0, "", err
	}
	var seq uint64
	_, err = fmt.Sscan(seqText, &seq)
	return seq, hash, err
}
func (s *Spool) Append(ctx context.Context, e model.Event, priority int) (bool, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return false, err
	}
	size, err := s.Bytes(ctx)
	if err != nil {
		return false, err
	}
	if (priority <= 1 && size > s.max*8/10) || size > s.max {
		return false, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO queue(sequence,event,priority,size,created_at) VALUES(?,?,?,?,?)`, e.Sequence, b, priority, len(b), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO meta(key,value) VALUES('sequence',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, fmt.Sprint(e.Sequence)); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO meta(key,value) VALUES('hash',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, e.Hash); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
func (s *Spool) Batch(ctx context.Context, limit int) ([]model.Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT event FROM queue ORDER BY sequence LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var b []byte
		var e model.Event
		if err = rows.Scan(&b); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
func (s *Spool) Ack(ctx context.Context, sequence uint64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM queue WHERE sequence<=?`, sequence)
	return err
}
func (s *Spool) Bytes(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size),0) FROM queue`).Scan(&n)
	return n, err
}
func (s *Spool) Count(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM queue`).Scan(&n)
	return n, err
}
