// Package state is the durable source of truth for GatePass resources.
package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type Service struct {
	ID, Name, URL, Source string
	Sensitive             bool
	CreatedAt             time.Time
}
type Share struct {
	ID, ServiceID, Hostname, Status, CredentialHash string
	CreatedAt, ExpiresAt                            time.Time
	MaximumDevices                                  int
	MaximumUses                                     *int
	AllowedCIDRs                                    []string
	RequireHTTPS                                    bool
}
type Session struct {
	ID, ShareID, TokenHash, Device, IP string
	CreatedAt, LastActive, ExpiresAt   time.Time
	Revoked                            bool
}
type AuditEvent struct {
	ID                                                                             int64
	At                                                                             time.Time
	Type, ShareID, ServiceID, SourceIP, SessionID, Result, Reason, Actor, Metadata string
}
type Store struct {
	db   *sql.DB
	path string
}

func Open(path string) (*Store, error) {
	db, e := sql.Open("sqlite", path)
	if e != nil {
		return nil, e
	}
	s := &Store{db: db, path: path}
	if e = s.Migrate(context.Background()); e != nil {
		db.Close()
		return nil, e
	}
	return s, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Path() string { return s.path }
func (s *Store) Migrate(ctx context.Context) error {
	_, e := s.db.ExecContext(ctx, `PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS services(id TEXT PRIMARY KEY,name TEXT NOT NULL,url TEXT NOT NULL,source TEXT NOT NULL,sensitive INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS shares(id TEXT PRIMARY KEY,service_id TEXT NOT NULL REFERENCES services(id),hostname TEXT NOT NULL UNIQUE,status TEXT NOT NULL,credential_hash TEXT NOT NULL,created_at TEXT NOT NULL,expires_at TEXT NOT NULL,maximum_devices INTEGER NOT NULL,maximum_uses INTEGER,allowed_cidrs TEXT NOT NULL,require_https INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,share_id TEXT NOT NULL REFERENCES shares(id),token_hash TEXT NOT NULL UNIQUE,device TEXT NOT NULL,ip TEXT NOT NULL,created_at TEXT NOT NULL,last_active TEXT NOT NULL,expires_at TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,type TEXT NOT NULL,share_id TEXT,service_id TEXT,source_ip TEXT,session_id TEXT,result TEXT NOT NULL,reason TEXT,actor TEXT NOT NULL,metadata TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS provider_resources(share_id TEXT PRIMARY KEY REFERENCES shares(id),path TEXT NOT NULL,backup_path TEXT,created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_shares_status ON shares(status,expires_at); CREATE INDEX IF NOT EXISTS idx_sessions_share ON sessions(share_id,revoked);`)
	return e
}
func tm(t time.Time) string    { return t.UTC().Format(time.RFC3339Nano) }
func parse(v string) time.Time { t, _ := time.Parse(time.RFC3339Nano, v); return t }
func (s *Store) AddService(ctx context.Context, v Service) error {
	_, e := s.db.ExecContext(ctx, "INSERT INTO services VALUES(?,?,?,?,?,?)", v.ID, v.Name, v.URL, v.Source, v.Sensitive, tm(v.CreatedAt))
	return e
}
func (s *Store) Service(ctx context.Context, id string) (Service, error) {
	var v Service
	var at string
	e := s.db.QueryRowContext(ctx, "SELECT id,name,url,source,sensitive,created_at FROM services WHERE id=?", id).Scan(&v.ID, &v.Name, &v.URL, &v.Source, &v.Sensitive, &at)
	v.CreatedAt = parse(at)
	return v, e
}
func (s *Store) Services(ctx context.Context) ([]Service, error) {
	r, e := s.db.QueryContext(ctx, "SELECT id,name,url,source,sensitive,created_at FROM services ORDER BY name")
	if e != nil {
		return nil, e
	}
	defer r.Close()
	var out []Service
	for r.Next() {
		var v Service
		var at string
		if e = r.Scan(&v.ID, &v.Name, &v.URL, &v.Source, &v.Sensitive, &at); e != nil {
			return nil, e
		}
		v.CreatedAt = parse(at)
		out = append(out, v)
	}
	return out, r.Err()
}
func (s *Store) CreateShare(ctx context.Context, v Share, path string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		cidrs, _ := json.Marshal(v.AllowedCIDRs)
		_, e := tx.ExecContext(ctx, "INSERT INTO shares VALUES(?,?,?,?,?,?,?,?,?,?,?)", v.ID, v.ServiceID, v.Hostname, v.Status, v.CredentialHash, tm(v.CreatedAt), tm(v.ExpiresAt), v.MaximumDevices, v.MaximumUses, string(cidrs), v.RequireHTTPS)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO provider_resources VALUES(?,?,NULL,?)", v.ID, path, tm(time.Now()))
		return e
	})
}
func scanShare(row interface{ Scan(...any) error }) (Share, error) {
	var v Share
	var c, created, expires string
	var max sql.NullInt64
	e := row.Scan(&v.ID, &v.ServiceID, &v.Hostname, &v.Status, &v.CredentialHash, &created, &expires, &v.MaximumDevices, &max, &c, &v.RequireHTTPS)
	if e != nil {
		return v, e
	}
	v.CreatedAt = parse(created)
	v.ExpiresAt = parse(expires)
	if max.Valid {
		x := int(max.Int64)
		v.MaximumUses = &x
	}
	_ = json.Unmarshal([]byte(c), &v.AllowedCIDRs)
	return v, nil
}
func (s *Store) Share(ctx context.Context, id string) (Share, error) {
	return scanShare(s.db.QueryRowContext(ctx, "SELECT * FROM shares WHERE id=?", id))
}
func (s *Store) ShareByHostname(ctx context.Context, hostname string) (Share, error) {
	return scanShare(s.db.QueryRowContext(ctx, "SELECT * FROM shares WHERE hostname=?", hostname))
}
func (s *Store) Shares(ctx context.Context) ([]Share, error) {
	r, e := s.db.QueryContext(ctx, "SELECT * FROM shares ORDER BY expires_at")
	if e != nil {
		return nil, e
	}
	defer r.Close()
	var out []Share
	for r.Next() {
		v, e := scanShare(r)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, r.Err()
}
func (s *Store) RevokeShare(ctx context.Context, id string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, e := tx.ExecContext(ctx, "UPDATE shares SET status='revoked' WHERE id=? AND status='active'", id); e != nil {
			return e
		}
		_, e := tx.ExecContext(ctx, "UPDATE sessions SET revoked=1 WHERE share_id=?", id)
		return e
	})
}
func (s *Store) SetShareStatus(ctx context.Context, id, status string) error {
	_, e := s.db.ExecContext(ctx, "UPDATE shares SET status=? WHERE id=?", status, id)
	return e
}
func (s *Store) ExtendShare(ctx context.Context, id string, until time.Time) error {
	r, e := s.db.ExecContext(ctx, "UPDATE shares SET expires_at=? WHERE id=? AND status='active'", tm(until), id)
	if e != nil {
		return e
	}
	n, _ := r.RowsAffected()
	if n == 0 {
		return fmt.Errorf("active share %s not found", id)
	}
	return nil
}
func (s *Store) RotateCredential(ctx context.Context, id, hash string, revoke bool) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, e := tx.ExecContext(ctx, "UPDATE shares SET credential_hash=? WHERE id=? AND status='active'", hash, id); e != nil {
			return e
		}
		if revoke {
			_, e := tx.ExecContext(ctx, "UPDATE sessions SET revoked=1 WHERE share_id=?", id)
			return e
		}
		return nil
	})
}
func (s *Store) AddSession(ctx context.Context, v Session) error {
	_, e := s.db.ExecContext(ctx, "INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?,?)", v.ID, v.ShareID, v.TokenHash, v.Device, v.IP, tm(v.CreatedAt), tm(v.LastActive), tm(v.ExpiresAt), v.Revoked)
	return e
}
func (s *Store) SessionByToken(ctx context.Context, hash string) (Session, error) {
	var v Session
	var a, b, c string
	e := s.db.QueryRowContext(ctx, "SELECT * FROM sessions WHERE token_hash=?", hash).Scan(&v.ID, &v.ShareID, &v.TokenHash, &v.Device, &v.IP, &a, &b, &c, &v.Revoked)
	v.CreatedAt = parse(a)
	v.LastActive = parse(b)
	v.ExpiresAt = parse(c)
	return v, e
}
func (s *Store) Sessions(ctx context.Context, share string) ([]Session, error) {
	r, e := s.db.QueryContext(ctx, "SELECT * FROM sessions WHERE share_id=? ORDER BY last_active DESC", share)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	var o []Session
	for r.Next() {
		var v Session
		var a, b, c string
		if e = r.Scan(&v.ID, &v.ShareID, &v.TokenHash, &v.Device, &v.IP, &a, &b, &c, &v.Revoked); e != nil {
			return nil, e
		}
		v.CreatedAt = parse(a)
		v.LastActive = parse(b)
		v.ExpiresAt = parse(c)
		o = append(o, v)
	}
	return o, r.Err()
}
func (s *Store) RevokeSession(ctx context.Context, id string) error {
	_, e := s.db.ExecContext(ctx, "UPDATE sessions SET revoked=1 WHERE id=?", id)
	return e
}
func (s *Store) TouchSession(ctx context.Context, id string, at time.Time) error {
	_, e := s.db.ExecContext(ctx, "UPDATE sessions SET last_active=? WHERE id=?", tm(at), id)
	return e
}
func (s *Store) Audit(ctx context.Context, v AuditEvent) error {
	_, e := s.db.ExecContext(ctx, "INSERT INTO audit_events(at,type,share_id,service_id,source_ip,session_id,result,reason,actor,metadata) VALUES(?,?,?,?,?,?,?,?,?,?)", tm(time.Now()), v.Type, v.ShareID, v.ServiceID, v.SourceIP, v.SessionID, v.Result, v.Reason, v.Actor, v.Metadata)
	return e
}
func (s *Store) AuditEvents(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	r, e := s.db.QueryContext(ctx, "SELECT id,at,type,share_id,service_id,source_ip,session_id,result,reason,actor,metadata FROM audit_events ORDER BY id DESC LIMIT ?", limit)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	var out []AuditEvent
	for r.Next() {
		var v AuditEvent
		var at string
		if e = r.Scan(&v.ID, &at, &v.Type, &v.ShareID, &v.ServiceID, &v.SourceIP, &v.SessionID, &v.Result, &v.Reason, &v.Actor, &v.Metadata); e != nil {
			return nil, e
		}
		v.At = parse(at)
		out = append(out, v)
	}
	return out, r.Err()
}
func (s *Store) Counts(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	for _, table := range []string{"services", "shares", "sessions", "audit_events", "provider_resources"} {
		var n int
		if e := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); e != nil {
			return nil, e
		}
		out[table] = n
	}
	return out, nil
}
func (s *Store) Expired(ctx context.Context, now time.Time) ([]Share, error) {
	r, e := s.db.QueryContext(ctx, "SELECT * FROM shares WHERE status='active' AND expires_at<=?", tm(now))
	if e != nil {
		return nil, e
	}
	defer r.Close()
	var o []Share
	for r.Next() {
		v, e := scanShare(r)
		if e != nil {
			return nil, e
		}
		o = append(o, v)
	}
	return o, r.Err()
}
func (s *Store) ProviderPath(ctx context.Context, id string) (string, error) {
	var p string
	e := s.db.QueryRowContext(ctx, "SELECT path FROM provider_resources WHERE share_id=?", id).Scan(&p)
	return p, e
}
func (s *Store) Integrity(ctx context.Context) error {
	var result string
	if e := s.db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); e != nil {
		return e
	}
	if result != "ok" {
		return fmt.Errorf("sqlite integrity check: %s", result)
	}
	return nil
}
func (s *Store) withTx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	if e = f(tx); e != nil {
		_ = tx.Rollback()
		return e
	}
	return tx.Commit()
}
