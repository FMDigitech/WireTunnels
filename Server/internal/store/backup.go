// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	sqlitedriver "github.com/ncruces/go-sqlite3/driver"

	"wtd/internal/secrets"
)

// Backups (PROGETTO-WTD.md 12, point 10): only with VACUUM INTO towards the same encrypted VFS,
// so the copy is consistent, encrypted with the same key and keeps its page checksums. A file
// copy of a live store could catch it halfway through a write.
//
// A backup is only as useful as the key: it is encrypted with the store key, so whoever keeps
// a backup must keep a copy of the key too (12, point 12).

// Backup writes a consistent, verified copy of the store to dst, which must not exist.
func (s *Store) Backup(ctx context.Context, dst string) error {
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s already exists", dst)
	}
	_, err := s.DB.ExecContext(ctx, "VACUUM INTO ?", uri(dst, s.handle, ""))
	if err != nil {
		os.Remove(dst)
		return fmt.Errorf("backup: %w", translate(err))
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		os.Remove(dst)
		return err
	}
	if _, err := checkHandle(ctx, dst, s.handle); err != nil {
		os.Remove(dst)
		return fmt.Errorf("the backup does not pass verification, removed: %w", err)
	}
	return nil
}

// Check opens a store or a backup read-only and verifies it like Open does (key, page
// checksums, full integrity check, schema not newer than this binary) without changing it. It
// returns the schema version.
func Check(ctx context.Context, path string, key secrets.Secret) (int, error) {
	if key.Len() != secrets.KeyLength {
		return 0, ErrWrongKey
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("%s does not exist", path)
	}
	if err := checkFiles(path); err != nil {
		return 0, err
	}
	registerVFS()
	h := ring.add(key)
	defer ring.remove(h)
	return checkHandle(ctx, path, h)
}

// View runs fn on a store or backup opened read-only, after the same verification as Check.
func View(ctx context.Context, path string, key secrets.Secret, fn func(*sql.DB) error) error {
	if _, err := Check(ctx, path, key); err != nil {
		return err
	}
	h := ring.add(key)
	defer ring.remove(h)
	db, err := sqlitedriver.Open(uri(path, h, "ro"), nil)
	if err != nil {
		return translate(err)
	}
	defer db.Close()
	return fn(db)
}

func checkHandle(ctx context.Context, path, handle string) (int, error) {
	db, err := sqlitedriver.Open(uri(path, handle, "ro"), nil)
	if err != nil {
		return 0, translate(err)
	}
	defer db.Close()
	s := &Store{DB: db, path: path}
	if err := s.verify(ctx); err != nil {
		return 0, err
	}
	v, err := s.SchemaVersion(ctx)
	if err != nil {
		return 0, translate(err)
	}
	if v > LatestSchemaVersion() {
		return v, fmt.Errorf("%w (backup schema %d, this binary knows %d)", ErrNewerSchema, v, LatestSchemaVersion())
	}
	return v, nil
}

func uri(path, handle, mode string) string {
	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{}
	q.Set("vfs", vfsName)
	q.Set("textkey", handle)
	if mode != "" {
		q.Set("mode", mode)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Restore replaces the store at path with a verified backup. The store must be closed (the
// caller holds the data directory lock). The current files are moved aside, not deleted, to
// keepDir with the suffix given, so a mistaken restore can be undone by hand.
func Restore(ctx context.Context, path, backup string, key secrets.Secret, keepDir string) (int, error) {
	v, err := Check(ctx, backup, key)
	if err != nil {
		return 0, fmt.Errorf("the backup cannot be restored: %w", err)
	}
	tmp := path + ".restore"
	os.Remove(tmp)
	if err := copyFile(backup, tmp); err != nil {
		os.Remove(tmp)
		return 0, err
	}
	stamp := time.Now().UTC().Format("20060102T150405Z")
	for _, suf := range []string{"", "-wal", "-shm"} {
		if _, err := os.Lstat(path + suf); err == nil {
			aside := filepath.Join(keepDir, "replaced-"+stamp+".db"+suf)
			if err := os.Rename(path+suf, aside); err != nil {
				os.Remove(tmp)
				return 0, fmt.Errorf("moving the current store aside: %w", err)
			}
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return 0, err
	}
	return v, syncDir(filepath.Dir(path))
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func syncDir(d string) error {
	f, err := os.Open(d)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
