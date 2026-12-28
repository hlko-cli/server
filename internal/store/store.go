// Package store is the server's SQLite database: the single account, its
// sessions, and the encrypted credential vault and saved servers. The server
// only ever holds ciphertext for credentials.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no CGO)
)

// ErrExists is returned when an account already exists.
var ErrExists = errors.New("an account already exists")

// Account is the one user of this server.
type Account struct {
	Username     string
	PasswordHash string
	TOTPSecret   string
	TOTPLastStep int64
	CreatedAt    time.Time
}

// Record is a saved SSH server as the client stores it. SecretEnc is
// ciphertext the server cannot read.
type Record struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Auth        string `json:"auth"`
	Fingerprint string `json:"fingerprint"`
	SecretEnc   []byte `json:"secretEnc"`
}

// Store is the database handle.
type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS account (
	id             INTEGER PRIMARY KEY CHECK (id = 1),
	username       TEXT    NOT NULL,
	password_hash  TEXT    NOT NULL,
	totp_secret    TEXT    NOT NULL,
	totp_last_step INTEGER NOT NULL DEFAULT 0,
	created_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS backup_codes (
	hash TEXT PRIMARY KEY,
	used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
	token_hash TEXT PRIMARY KEY,
	kind       TEXT    NOT NULL,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS vault (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	wrapped    TEXT    NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS servers (
	id          TEXT PRIMARY KEY,
	name        TEXT    NOT NULL,
	host        TEXT    NOT NULL,
	port        INTEGER NOT NULL,
	username    TEXT    NOT NULL,
	auth        TEXT    NOT NULL,
	fingerprint TEXT    NOT NULL DEFAULT '',
	secret_enc  BLOB    NOT NULL,
	updated_at  INTEGER NOT NULL
);`

// Open opens (creating if needed) the database at path. The file is private to its owner.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // the server and the admin TUI are the only writers; WAL + busy timeout covers both
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init database: %w", err)
	}
	_ = os.Chmod(path, 0o600)
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func now() int64 { return time.Now().Unix() }

// ---- account ----

// Account returns the account, or nil if none exists.
func (s *Store) Account(ctx context.Context) (*Account, error) {
	var a Account
	var created int64
	err := s.db.QueryRowContext(ctx,
		`SELECT username, password_hash, totp_secret, totp_last_step, created_at FROM account WHERE id = 1`).
		Scan(&a.Username, &a.PasswordHash, &a.TOTPSecret, &a.TOTPLastStep, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.CreatedAt = time.Unix(created, 0)
	return &a, nil
}

// CreateAccount stores the account and its backup-code hashes. It fails with
// ErrExists if an account is already there.
func (s *Store) CreateAccount(ctx context.Context, username, passwordHash, totpSecret string, backupHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM account`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrExists
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO account (id, username, password_hash, totp_secret, created_at) VALUES (1, ?, ?, ?, ?)`,
		username, passwordHash, totpSecret, now()); err != nil {
		return err
	}
	for _, h := range backupHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO backup_codes (hash) VALUES (?)`, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RemoveAccount deletes the account and everything stored under it.
func (s *Store) RemoveAccount(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, t := range []string{"backup_codes", "sessions", "vault", "servers", "account"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ChangePassword stores a new password hash (and, if given, the re-wrapped
// vault key) and ends every session.
func (s *Store) ChangePassword(ctx context.Context, newHash string, newVault *string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `UPDATE account SET password_hash = ? WHERE id = 1`, newHash); err != nil {
		return err
	}
	if newVault != nil {
		if _, err := tx.ExecContext(ctx, `UPDATE vault SET wrapped = ?, updated_at = ? WHERE id = 1`, *newVault, now()); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdatePassword changes only the password hash (an API password change; the
// client uploads the re-wrapped vault itself).
func (s *Store) UpdatePassword(ctx context.Context, newHash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE account SET password_hash = ? WHERE id = 1`, newHash)
	return err
}

// ResetCredentials is "forgot password": it deletes the vault, every saved
// server and every session (none of it can be decrypted without the old
// password) and sets a new password hash. The authenticator stays.
func (s *Store) ResetCredentials(ctx context.Context, newHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, t := range []string{"servers", "vault", "sessions"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+t); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE account SET password_hash = ? WHERE id = 1`, newHash); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumeTOTPStep records step as used. It returns false if that step (or a
// later one) was already used, which blocks replaying a code.
func (s *Store) ConsumeTOTPStep(ctx context.Context, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE account SET totp_last_step = ? WHERE id = 1 AND totp_last_step < ?`, step, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// UseBackupCode marks a backup code (by hash) used. It returns false if the
// code is unknown or already used.
func (s *Store) UseBackupCode(ctx context.Context, hash string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE backup_codes SET used = 1 WHERE hash = ? AND used = 0`, hash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ---- sessions ----

// Session kinds.
const (
	KindPending = "pending" // password accepted, authenticator code still needed
	KindSession = "session" // fully signed in
)

// CreateSession stores a hashed token valid for ttl.
func (s *Store) CreateSession(ctx context.Context, tokenHash, kind string, ttl time.Duration) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, kind, expires_at, created_at) VALUES (?, ?, ?, ?)`,
		tokenHash, kind, time.Now().Add(ttl).Unix(), now())
	return err
}

// SessionValid reports whether the token exists, has the kind and has not expired.
func (s *Store) SessionValid(ctx context.Context, tokenHash, kind string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sessions WHERE token_hash = ? AND kind = ? AND expires_at > ?`,
		tokenHash, kind, now()).Scan(&n)
	return n > 0, err
}

// DeleteSession removes one session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// PurgeExpired removes expired sessions.
func (s *Store) PurgeExpired(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now())
	return err
}

// ---- vault ----

// Vault returns the wrapped vault key JSON.
func (s *Store) Vault(ctx context.Context) (string, bool, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT wrapped FROM vault WHERE id = 1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return raw, err == nil, err
}

// PutVault stores the wrapped vault key JSON.
func (s *Store) PutVault(ctx context.Context, raw string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vault (id, wrapped, updated_at) VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET wrapped = excluded.wrapped, updated_at = excluded.updated_at`,
		raw, now())
	return err
}

// ---- saved servers ----

// Servers lists the saved servers.
func (s *Store) Servers(ctx context.Context) ([]Record, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, host, port, username, auth, fingerprint, secret_enc FROM servers ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Record{}
	for rows.Next() {
		var r Record
		if err := rows.Scan(&r.ID, &r.Name, &r.Host, &r.Port, &r.Username, &r.Auth, &r.Fingerprint, &r.SecretEnc); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ServerExists reports whether id is saved.
func (s *Store) ServerExists(ctx context.Context, id string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE id = ?`, id).Scan(&n)
	return n > 0, err
}

// CountServers returns how many servers are saved.
func (s *Store) CountServers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&n)
	return n, err
}

// SaveServer inserts or updates a saved server.
func (s *Store) SaveServer(ctx context.Context, r Record) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO servers (id, name, host, port, username, auth, fingerprint, secret_enc, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET name = excluded.name, host = excluded.host, port = excluded.port,
	username = excluded.username, auth = excluded.auth, fingerprint = excluded.fingerprint,
	secret_enc = excluded.secret_enc, updated_at = excluded.updated_at`,
		r.ID, r.Name, r.Host, r.Port, r.Username, r.Auth, r.Fingerprint, r.SecretEnc, now())
	return err
}

// DeleteServer removes a saved server; it reports whether one existed.
func (s *Store) DeleteServer(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM servers WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
