// SPDX-License-Identifier: Apache-2.0

// Package store keeps phones and permits in SQLite. Losing the file is harmless: the apps notice that
// their permits are gone and ask for new ones.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	_ "modernc.org/sqlite" // the driver
)

var (
	// ErrUnknown means that there is no such device or permit.
	ErrUnknown = errors.New("unknown")
	// ErrCounter means that a signature was used before, or is older than one that was.
	ErrCounter = errors.New("the signature counter did not rise")
	// ErrTooMany means that a phone has the most permits it may have.
	ErrTooMany = errors.New("too many permits")
)

// MaxPermits is how many servers one phone can accept.
const MaxPermits = 50

const schema = `
CREATE TABLE IF NOT EXISTS device (
	key_id      BLOB PRIMARY KEY,
	public_key  BLOB NOT NULL,
	counter     INTEGER NOT NULL,
	token       TEXT NOT NULL,
	token_since INTEGER NOT NULL,
	development INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS permit (
	id         TEXT PRIMARY KEY,
	key_id     BLOB NOT NULL REFERENCES device ON DELETE CASCADE,
	server_key BLOB NOT NULL,
	count      INTEGER,          -- NULL: this server shows no number
	last_day   INTEGER,          -- the day of its last push, in days since 1970
	version    TEXT NOT NULL DEFAULT '',
	UNIQUE (key_id, server_key)
) STRICT;
CREATE TABLE IF NOT EXISTS blocked (server_key BLOB PRIMARY KEY) STRICT;
`

// Store is the database.
type Store struct{ db *sql.DB }

// Open opens or makes the database file.
func Open(path string) (*Store, error) {
	q := url.Values{"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "foreign_keys(1)"}, "_txlock": {"immediate"}}
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(path)+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return &Store{db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Device is a phone that proved its push token.
type Device struct {
	KeyID, PublicKey []byte
	Counter          uint32
	Token            string
	Development      bool
}

// Device returns a phone by the ID of its attested key.
func (s *Store) Device(ctx context.Context, keyID []byte) (Device, error) {
	d := Device{KeyID: keyID}
	err := s.db.QueryRowContext(ctx, `SELECT public_key, counter, token, development FROM device WHERE key_id = ?`, keyID).
		Scan(&d.PublicKey, &d.Counter, &d.Token, &d.Development)
	return d, unknown(err)
}

func unknown(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnknown
	}
	return err
}

// PutDevice stores a phone with a token that it proved, and takes the token from any other: a reinstalled
// app has a new key, and its old one must not be pushed to as well.
func (s *Store) PutDevice(ctx context.Context, d Device, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device WHERE token = ? AND key_id <> ?`, d.Token, d.KeyID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO device (key_id, public_key, counter, token, token_since, development) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (key_id) DO UPDATE SET counter = max(counter, excluded.counter), token = excluded.token, token_since = excluded.token_since`,
			d.KeyID, d.PublicKey, d.Counter, d.Token, now.UnixMilli(), d.Development)
		return err
	})
}

// RaiseCounter records the counter of a signature, once.
func (s *Store) RaiseCounter(ctx context.Context, keyID []byte, counter uint32) error {
	r, err := s.db.ExecContext(ctx, `UPDATE device SET counter = ? WHERE key_id = ? AND counter < ?`, counter, keyID, counter)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n == 0 {
		return errors.Join(ErrCounter, err)
	}
	return nil
}

// ForgetToken removes the phone with a token that Apple reports as gone since then. A phone that proved the
// token again afterwards stays.
func (s *Store) ForgetToken(ctx context.Context, token string, since time.Time) (bool, error) {
	limit := time.Now()
	if !since.IsZero() {
		limit = since
	}
	r, err := s.db.ExecContext(ctx, `DELETE FROM device WHERE token = ? AND token_since <= ?`, token, limit.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}

// Permit lets the holder of ServerKey push to one phone.
type Permit struct {
	ID        string
	ServerKey []byte
}

// PutPermit returns the permit of a phone for a server, and makes it when there is none.
func (s *Store) PutPermit(ctx context.Context, keyID, serverKey []byte) (string, error) {
	var id string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT id FROM permit WHERE key_id = ? AND server_key = ?`, keyID, serverKey).Scan(&id)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM permit WHERE key_id = ?`, keyID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPermits {
			return ErrTooMany
		}
		id = rand.Text()
		_, err = tx.ExecContext(ctx, `INSERT INTO permit (id, key_id, server_key) VALUES (?, ?, ?)`, id, keyID, serverKey)
		return err
	})
	return id, err
}

// Permits lists the permits of a phone.
func (s *Store) Permits(ctx context.Context, keyID []byte) ([]Permit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, server_key FROM permit WHERE key_id = ? ORDER BY id`, keyID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Permit
	for rows.Next() {
		var p Permit
		if err := rows.Scan(&p.ID, &p.ServerKey); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeletePermit removes a permit of this phone. One that is gone already is no error.
func (s *Store) DeletePermit(ctx context.Context, keyID []byte, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM permit WHERE id = ? AND key_id = ?`, id, keyID)
	return err
}

// ServerKey returns the only key that may use a permit, and whether that key is blocked.
func (s *Store) ServerKey(ctx context.Context, permit string) (key []byte, blocked bool, err error) {
	err = s.db.QueryRowContext(ctx, `
		SELECT server_key, EXISTS (SELECT 1 FROM blocked b WHERE b.server_key = p.server_key) FROM permit p WHERE id = ?`, permit).
		Scan(&key, &blocked)
	return key, blocked, unknown(err)
}

// Target is where a push goes.
type Target struct {
	Token       string
	Development bool
	Total       *int // the number for the icon over all servers, nil for none
}

// Use records a push with a permit and returns where it goes. A push that has a say in the number sets it,
// to nil when the server shows none.
func (s *Store) Use(ctx context.Context, permit string, setCount bool, count *int, version string, now time.Time) (Target, error) {
	var t Target
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var keyID []byte
		err := tx.QueryRowContext(ctx, `UPDATE permit SET count = iif(?, ?, count), last_day = ?, version = ? WHERE id = ? RETURNING key_id`,
			setCount, count, day(now), version, permit).Scan(&keyID)
		if err != nil {
			return unknown(err)
		}
		return tx.QueryRowContext(ctx, `
			SELECT token, development, (SELECT sum(count) FROM permit WHERE key_id = d.key_id) FROM device d WHERE key_id = ?`, keyID).
			Scan(&t.Token, &t.Development, &t.Total)
	})
	return t, err
}

func day(t time.Time) int64 { return t.Unix() / 86400 }

// Block refuses every push of a server key, or allows it again.
func (s *Store) Block(ctx context.Context, serverKey []byte, blocked bool) error {
	q := `DELETE FROM blocked WHERE server_key = ?`
	if blocked {
		q = `INSERT OR IGNORE INTO blocked (server_key) VALUES (?)`
	}
	_, err := s.db.ExecContext(ctx, q, serverKey)
	return err
}

// Stats are totals for the metrics.
type Stats struct {
	Devices, Permits            int
	ActiveServers, ActivePhones map[int]int    // by the number of days
	Versions                    map[string]int // servers of the last 30 days
}

// Windows are the periods, in days, in which a server or phone counts as active.
var Windows = []int{1, 7, 30}

// Stats counts phones, permits and active servers.
func (s *Store) Stats(ctx context.Context, now time.Time) (Stats, error) {
	st := Stats{ActiveServers: map[int]int{}, ActivePhones: map[int]int{}, Versions: map[string]int{}}
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM device), (SELECT count(*) FROM permit)`).Scan(&st.Devices, &st.Permits)
	if err != nil {
		return st, err
	}
	for _, days := range Windows {
		var servers, phones int
		err := s.db.QueryRowContext(ctx, `SELECT count(DISTINCT server_key), count(DISTINCT key_id) FROM permit WHERE last_day > ?`,
			day(now)-int64(days)).Scan(&servers, &phones)
		if err != nil {
			return st, err
		}
		st.ActiveServers[days], st.ActivePhones[days] = servers, phones
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT version, count(DISTINCT server_key) AS n FROM permit WHERE last_day > ? GROUP BY version ORDER BY n DESC, version`, day(now)-30)
	if err != nil {
		return st, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var version string
		var n int
		if err := rows.Scan(&version, &n); err != nil {
			return st, err
		}
		// A sender writes its own version, so the number of different ones is bounded here.
		if len(st.Versions) >= 20 {
			version = "other"
		}
		st.Versions[version] += n
	}
	return st, rows.Err()
}

func (s *Store) tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}
