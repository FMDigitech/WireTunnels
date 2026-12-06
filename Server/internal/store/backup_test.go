// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

var bg = context.Background()

func count(t *testing.T, s *Store) int {
	var n int
	s.DB.QueryRow("SELECT count(*) FROM meta WHERE key LIKE ?", marker+"%").Scan(&n)
	return n
}

func TestBackupAndRestore(t *testing.T) {
	p, k := create(t)
	s, _ := Open(bg, p, k)
	writeMarker(t, s) // some rows still in the WAL: the backup must include them
	dst := filepath.Join(filepath.Dir(p), "backup.db")
	if err := s.Backup(bg, dst); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(bg, dst); err == nil {
		t.Fatal("backup over an existing file")
	}
	// Changes after the backup...
	s.DB.Exec("DELETE FROM meta WHERE key LIKE ?", marker+"%")
	s.Close()

	st, _ := os.Stat(dst)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v", st.Mode())
	}
	b, _ := os.ReadFile(dst)
	if bytes.Contains(b, []byte(marker)) {
		t.Fatal("backup in clear text")
	}
	v, err := Check(bg, dst, k)
	if err != nil || v != LatestSchemaVersion() {
		t.Fatalf("check: %d %v", v, err)
	}
	if _, err := Check(bg, dst, newKey(t)); err == nil {
		t.Fatal("backup opened with another key")
	}
	// Check does not modify the backup.
	if b2, _ := os.ReadFile(dst); !bytes.Equal(b, b2) {
		t.Fatal("Check changed the backup")
	}

	// ...are undone by the restore; the replaced store is kept aside.
	keep := filepath.Join(filepath.Dir(p), "keep")
	os.Mkdir(keep, 0o700)
	if _, err := Restore(bg, p, dst, k, keep); err != nil {
		t.Fatal(err)
	}
	s, err = Open(bg, p, k)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, s); n != 20 {
		t.Fatalf("restored store has %d marker rows, want 20", n)
	}
	var v2 string
	s.DB.QueryRow("PRAGMA checksum_verification").Scan(&v2)
	s.Close()
	if v2 != "1" {
		t.Fatal("restored store lost its page checksums")
	}
	if es, _ := os.ReadDir(keep); len(es) == 0 {
		t.Fatal("replaced store not kept aside")
	}
}

func TestRestoreRefusesBadBackups(t *testing.T) {
	p, k := create(t)
	s, _ := Open(bg, p, k)
	writeMarker(t, s)
	dst := filepath.Join(filepath.Dir(p), "backup.db")
	s.Backup(bg, dst)
	// A backup written by a newer wtd.
	newer := filepath.Join(filepath.Dir(p), "newer.db")
	s.DB.Exec("PRAGMA user_version = 999")
	if err := s.Backup(bg, newer); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("backup of a newer schema: %v", err)
	}
	if _, err := os.Stat(newer); err == nil {
		t.Fatal("refused backup left on disk")
	}
	s.DB.Exec("VACUUM INTO ?", uri(newer, s.handle, "")) // the file a newer wtd would have written
	s.DB.Exec(fmt.Sprintf("PRAGMA user_version = %d", LatestSchemaVersion()))
	s.Close()
	keep := t.TempDir()

	orig, _ := os.ReadFile(dst)
	alt := bytes.Clone(orig)
	alt[len(alt)/2] ^= 0x5a
	bad := filepath.Join(filepath.Dir(p), "bad.db")
	os.WriteFile(bad, alt, 0o600)
	open := filepath.Join(filepath.Dir(p), "open.db")
	os.WriteFile(open, orig, 0o600)
	os.Chmod(open, 0o644)

	for name, c := range map[string]struct {
		file string
		want error
	}{
		"altered":        {bad, ErrDamaged},
		"newer schema":   {newer, ErrNewerSchema},
		"world-readable": {open, ErrFileMode},
	} {
		before, _ := os.ReadFile(p)
		_, err := Restore(bg, p, c.file, k, keep)
		if err == nil || (!errors.Is(err, c.want) && !errors.Is(err, ErrWrongKey)) {
			t.Errorf("%s: %v", name, err)
		}
		if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
			t.Errorf("%s: the store changed although the restore was refused", name)
		}
	}
	if _, err := Restore(bg, p, dst, newKey(t), keep); err == nil {
		t.Fatal("restore with another key")
	}
}
