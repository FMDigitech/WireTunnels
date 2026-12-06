// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"wtd/internal/secrets"
)

const marker = "wtd-PLAINTEXT-MARKER-4f1c"

func newKey(t *testing.T) secrets.Secret {
	t.Helper()
	b := make([]byte, secrets.KeyLength)
	rand.Read(b)
	return secrets.NewSecret(b)
}

func create(t *testing.T) (string, secrets.Secret) {
	t.Helper()
	syscall.Umask(0o077)
	p := filepath.Join(t.TempDir(), "wtd.db")
	k := newKey(t)
	s, err := Create(context.Background(), p, k)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	s.Close()
	return p, k
}

// writeMarker stores rows containing the marker, big enough to need overflow pages, and keeps
// some of them in the WAL (no checkpoint).
func writeMarker(t *testing.T, s *Store) {
	t.Helper()
	big := strings.Repeat(marker, 400)
	for i := 0; i < 20; i++ {
		if _, err := s.DB.Exec("INSERT INTO meta(key, value) VALUES(?, ?)", marker+string(rune('a'+i)), big); err != nil {
			t.Fatal(err)
		}
	}
}

func filesContain(t *testing.T, dir, needle string) []string {
	t.Helper()
	var found []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if bytes.Contains(b, []byte(needle)) {
			found = append(found, e.Name())
		}
	}
	return found
}

func TestCreateOpen(t *testing.T) {
	p, k := create(t)
	s, err := Open(context.Background(), p, k)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, _ := s.SchemaVersion(context.Background())
	if v != LatestSchemaVersion() || v < 1 {
		t.Fatalf("schema version %d, want %d", v, LatestSchemaVersion())
	}
	var id string
	if err := s.DB.QueryRow("SELECT value FROM meta WHERE key='instance_id'").Scan(&id); err != nil || len(id) != 32 {
		t.Fatalf("instance_id %q: %v", id, err)
	}
	var mode string
	s.DB.QueryRow("PRAGMA journal_mode").Scan(&mode)
	if mode != "wal" {
		t.Fatalf("journal_mode %q", mode)
	}
}

func TestCreateRefusesExisting(t *testing.T) {
	p, k := create(t)
	if _, err := Create(context.Background(), p, k); !errors.Is(err, ErrExists) {
		t.Fatalf("got %v, want ErrExists", err)
	}
}

func TestOpenMissing(t *testing.T) {
	_, err := Open(context.Background(), filepath.Join(t.TempDir(), "none.db"), newKey(t))
	if !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("got %v", err)
	}
}

// Acceptance (T0): the store is unreadable without the key; no plaintext on disk, not even in
// the WAL, while open and after closing.
func TestNoPlaintextOnDisk(t *testing.T) {
	p, k := create(t)
	s, err := Open(context.Background(), p, k)
	if err != nil {
		t.Fatal(err)
	}
	writeMarker(t, s)
	dir := filepath.Dir(p)
	// Positive control: the scan finds the marker when it is there.
	os.WriteFile(filepath.Join(dir, "control"), []byte(marker), 0o600)
	if got := filesContain(t, dir, marker); len(got) != 1 || got[0] != "control" {
		t.Fatalf("while open: marker found in %v", got)
	}
	if _, err := os.Stat(p + "-wal"); err != nil {
		t.Fatalf("expected a WAL file: %v", err)
	}
	s.Close()
	os.Remove(filepath.Join(dir, "control"))
	if got := filesContain(t, dir, marker); len(got) != 0 {
		t.Fatalf("after close: marker found in %v", got)
	}
}

func TestWrongKeyRefused(t *testing.T) {
	p, _ := create(t)
	_, err := Open(context.Background(), p, newKey(t))
	if !errors.Is(err, ErrWrongKey) {
		t.Fatalf("got %v, want ErrWrongKey", err)
	}
	if _, err := Open(context.Background(), p, secrets.NewSecret(make([]byte, 31))); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("short key: got %v", err)
	}
}

func TestChecksumsEnabled(t *testing.T) {
	p, k := create(t)
	s, err := Open(context.Background(), p, k)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var v string
	s.DB.QueryRow("PRAGMA checksum_verification").Scan(&v)
	if v != "1" {
		t.Fatalf("checksum_verification = %q", v)
	}
}

// Acceptance (T0): one altered byte is detected. With page checksums the store refuses to open
// (Open runs the full integrity check), whatever page is altered.
func TestTamperDetected(t *testing.T) {
	p, k := create(t)
	s, _ := Open(context.Background(), p, k)
	writeMarker(t, s)
	s.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	s.Close()
	orig, _ := os.ReadFile(p)
	pages := len(orig) / 4096
	if pages < 3 {
		t.Fatalf("store too small: %d pages", pages)
	}
	for page := 0; page < pages; page++ {
		alt := bytes.Clone(orig)
		alt[page*4096+1234] ^= 0x5a
		os.WriteFile(p, alt, 0o600)
		_, err := Open(context.Background(), p, k)
		if err == nil {
			t.Fatalf("alteration of page %d not detected", page+1)
		}
		if !errors.Is(err, ErrDamaged) && !errors.Is(err, ErrWrongKey) {
			t.Fatalf("page %d: unexpected error %v", page+1, err)
		}
	}
	os.WriteFile(p, orig, 0o600)
	s, err := Open(context.Background(), p, k)
	if err != nil {
		t.Fatalf("original store no longer opens: %v", err)
	}
	s.Close()
}

func TestFileModeRefused(t *testing.T) {
	p, k := create(t)
	os.Chmod(p, 0o644)
	if _, err := Open(context.Background(), p, k); !errors.Is(err, ErrFileMode) {
		t.Fatalf("got %v, want ErrFileMode", err)
	}
}

// The main file is created 0600 by wtd itself. The -wal and -shm files are created by SQLite
// with the process umask: under a permissive umask they would be readable by others, and the
// next Open refuses them. This is why the wtd commands set umask 077 before anything else.
func TestFileModesUnderPermissiveUmask(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	p := filepath.Join(t.TempDir(), "wtd.db")
	k := newKey(t)
	s, err := Create(context.Background(), p, k)
	if err != nil {
		t.Fatal(err)
	}
	writeMarker(t, s)
	modes := map[string]os.FileMode{}
	for _, suf := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(p + suf); err == nil {
			modes["wtd.db"+suf] = st.Mode().Perm()
		}
	}
	s.Close()
	t.Logf("file modes under umask 022: %v", modes)
	if modes["wtd.db"] != 0o600 {
		t.Fatalf("main file mode %v, want 0600", modes["wtd.db"])
	}
	if m, ok := modes["wtd.db-wal"]; ok && m&0o077 != 0 {
		os.WriteFile(p+"-wal", nil, m) // keep a WAL file around with its permissive mode
		os.Chmod(p+"-wal", m)
		if _, err := Open(context.Background(), p, k); !errors.Is(err, ErrFileMode) {
			t.Fatalf("permissive -wal (%v) not refused: %v", m, err)
		}
	}
}

func TestNewerSchemaRefused(t *testing.T) {
	p, k := create(t)
	s, _ := Open(context.Background(), p, k)
	s.DB.Exec("PRAGMA user_version = 999")
	s.Close()
	if _, err := Open(context.Background(), p, k); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("got %v, want ErrNewerSchema", err)
	}
}

// The connection string carries only a random handle, never the key.
func TestKeyNotInConnectionString(t *testing.T) {
	p, k := create(t)
	s, err := Open(context.Background(), p, k)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !strings.HasPrefix(s.handle, "wtd-handle-") {
		t.Fatalf("unexpected handle %q", s.handle)
	}
	if strings.Contains(s.handle, string(k.Bytes())) || strings.Contains(s.handle, fmt.Sprintf("%x", k.Bytes())) {
		t.Fatal("key material in the handle")
	}
}

func TestCloseForgetsKey(t *testing.T) {
	p, k := create(t)
	before := len(ring.keys)
	s, _ := Open(context.Background(), p, k)
	if len(ring.keys) != before+1 {
		t.Fatalf("keyring size %d, want %d", len(ring.keys), before+1)
	}
	s.Close()
	if len(ring.keys) != before {
		t.Fatalf("keyring not cleared on close: %d", len(ring.keys))
	}
	if ring.KDF("wtd-handle-unknown") != nil {
		t.Fatal("unknown handle accepted")
	}
}
