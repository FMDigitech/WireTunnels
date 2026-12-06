// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

// Package store is the encrypted SQLite store of wtd: the single source of truth for the
// desired state. It is encrypted at rest with Adiantum and every page carries a checksum that
// is encrypted together with the page, so pages altered without the key are rejected on read.
// See PROGETTO-WTD.md, sections 4.3 and 12.10, and Prove-wtd/cifratura-sqlite (part 2).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"syscall"

	sqlite3 "github.com/ncruces/go-sqlite3"
	sqlitedriver "github.com/ncruces/go-sqlite3/driver"

	"wtd/internal/secrets"
)

// Errors meant to be shown to an administrator, instead of SQLite's raw messages.
var (
	ErrNotInitialized = errors.New("the store does not exist: run `wtd init` first")
	ErrExists         = errors.New("a store already exists at this path")
	ErrWrongKey       = errors.New("the encryption key does not match the store, or the store is damaged")
	ErrDamaged        = errors.New("the store is damaged: restore it from a backup")
	ErrNoChecksum     = errors.New("the store has no page checksums: it was not created by wtd")
	ErrNewerSchema    = errors.New("the store was written by a newer version of wtd")
	ErrFileMode       = errors.New("a store file is accessible by other users: 0600 or stricter is required")
)

// Store is an open encrypted store.
type Store struct {
	DB     *sql.DB
	path   string
	handle string
}

// Create makes a new empty store at path, encrypted with key, with page checksums enabled and
// all migrations applied. It refuses to touch an existing file.
func Create(ctx context.Context, path string, key secrets.Secret) (*Store, error) {
	if key.Len() != secrets.KeyLength {
		return nil, ErrWrongKey
	}
	// Create the file ourselves with 0600, whatever the umask, and never over an existing one.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrExists
		}
		return nil, err
	}
	f.Close()
	cleanup := func() {
		for _, suf := range []string{"", "-wal", "-shm"} {
			os.Remove(path + suf)
		}
	}
	db, handle, err := openDB(path, key)
	if err != nil {
		cleanup()
		return nil, err
	}
	// Checksums must be enabled while the database is empty, on a single connection.
	db.SetMaxOpenConns(1)
	err = withRaw(ctx, db, func(c *sqlite3.Conn) error { return c.EnableChecksums("main") })
	if err == nil {
		err = migrate(ctx, db)
	}
	db.Close()
	ring.remove(handle)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("creating the store: %w", err)
	}
	return Open(ctx, path, key)
}

// Open opens an existing store and refuses it unless: its files are private to the process
// user, the key matches, page checksums are active, the full integrity check passes and the
// schema is not newer than this binary. Pending migrations are applied.
func Open(ctx context.Context, path string, key secrets.Secret) (*Store, error) {
	if key.Len() != secrets.KeyLength {
		return nil, ErrWrongKey
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotInitialized
	}
	if err := checkFiles(path); err != nil {
		return nil, err
	}
	db, handle, err := openDB(path, key)
	if err != nil {
		return nil, err
	}
	s := &Store{DB: db, path: path, handle: handle}
	if err := s.verify(ctx); err != nil {
		s.Close()
		return nil, err
	}
	if err := migrate(ctx, db); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) verify(ctx context.Context) error {
	var n int
	if err := s.DB.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&n); err != nil {
		return translate(err)
	}
	var v string
	if err := s.DB.QueryRowContext(ctx, "PRAGMA checksum_verification").Scan(&v); err != nil {
		return translate(err)
	}
	if v != "1" {
		return ErrNoChecksum
	}
	return s.IntegrityCheck(ctx)
}

// IntegrityCheck runs SQLite's full integrity check. Combined with page checksums it detects
// pages altered without the key. It does NOT detect pages rolled back to an older version.
func (s *Store) IntegrityCheck(ctx context.Context) error {
	rows, err := s.DB.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return translate(err)
	}
	defer rows.Close()
	var report []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return translate(err)
		}
		report = append(report, line)
	}
	if err := rows.Err(); err != nil {
		return translate(err)
	}
	if len(report) == 1 && report[0] == "ok" {
		return nil
	}
	if len(report) > 5 {
		report = append(report[:5], "...")
	}
	return fmt.Errorf("%w (integrity check: %s)", ErrDamaged, strings.Join(report, "; "))
}

// SchemaVersion is the number of migrations applied.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := s.DB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v)
	return v, err
}

// Path is the path of the main store file.
func (s *Store) Path() string { return s.path }

// Close closes the store and forgets its key.
func (s *Store) Close() error {
	err := s.DB.Close()
	ring.remove(s.handle)
	return err
}

func openDB(path string, key secrets.Secret) (*sql.DB, string, error) {
	registerVFS()
	handle := ring.add(key)
	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{}
	q.Set("vfs", vfsName)
	q.Set("textkey", handle)
	u.RawQuery = q.Encode()
	db, err := sqlitedriver.Open(u.String(), initConn)
	if err != nil {
		ring.remove(handle)
		return nil, "", translate(err)
	}
	return db, handle, nil
}

// initConn runs on every new pooled connection.
func initConn(c *sqlite3.Conn) error {
	return c.Exec(`
		PRAGMA busy_timeout = 10000;
		PRAGMA foreign_keys = ON;
		PRAGMA temp_store = MEMORY;
		PRAGMA journal_mode = WAL;
		PRAGMA synchronous = FULL;`)
}

func withRaw(ctx context.Context, db *sql.DB, f func(*sqlite3.Conn) error) error {
	c, err := db.Conn(ctx)
	if err != nil {
		return translate(err)
	}
	defer c.Close()
	return c.Raw(func(dc any) error { return f(dc.(sqlitedriver.Conn).Raw()) })
}

// checkFiles refuses store files that are not regular, not owned by the process user, or
// readable or writable by group or others (SQLite would create them 0644 under umask 022).
func checkFiles(path string) error {
	for _, suf := range []string{"", "-wal", "-shm"} {
		st, err := os.Lstat(path + suf)
		if errors.Is(err, os.ErrNotExist) && suf != "" {
			continue
		}
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrFileMode, path+suf)
		}
		if st.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: %s has mode %#o", ErrFileMode, path+suf, st.Mode().Perm())
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); !ok || int(sys.Uid) != os.Geteuid() {
			return fmt.Errorf("%w: %s is owned by another user", ErrFileMode, path+suf)
		}
	}
	return nil
}

// translate turns SQLite errors into the administrator-facing errors above.
func translate(err error) error {
	if err == nil {
		return nil
	}
	// The driver reports errors either as *sqlite3.Error or as bare code values.
	var code sqlite3.ErrorCode
	var ext sqlite3.ExtendedErrorCode
	var se *sqlite3.Error
	switch {
	case errors.As(err, &se):
		code, ext = se.Code(), se.ExtendedCode()
	case errors.As(err, &ext):
		code = sqlite3.ErrorCode(ext & 0xff)
	case errors.As(err, &code):
	}
	switch {
	case code == sqlite3.NOTADB, ext == sqlite3.IOERR_BADKEY:
		return fmt.Errorf("%w (%v)", ErrWrongKey, err)
	case code == sqlite3.CORRUPT, ext == sqlite3.IOERR_DATA:
		return fmt.Errorf("%w (%v)", ErrDamaged, err)
	}
	return err
}
