// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keyDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestGenerateAndLoad(t *testing.T) {
	p := filepath.Join(keyDir(t), "store.key")
	if err := GenerateKeyFile(p); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", st.Mode().Perm())
	}
	k, err := LoadKeyFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Zero()
	if k.Len() != KeyLength || bytes.Equal(k.Bytes(), make([]byte, KeyLength)) {
		t.Fatal("unexpected key content")
	}
	if err := GenerateKeyFile(p); err == nil {
		t.Fatal("GenerateKeyFile overwrote an existing key")
	}
}

func TestLoadRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T) string
		want  error
	}{
		{"permissions 0640", func(t *testing.T) string {
			p := filepath.Join(keyDir(t), "k")
			os.WriteFile(p, make([]byte, KeyLength), 0o640)
			os.Chmod(p, 0o640)
			return p
		}, ErrKeyPermissions},
		{"permissions 0604", func(t *testing.T) string {
			p := filepath.Join(keyDir(t), "k")
			os.WriteFile(p, make([]byte, KeyLength), 0o600)
			os.Chmod(p, 0o604)
			return p
		}, ErrKeyPermissions},
		{"symbolic link", func(t *testing.T) string {
			d := keyDir(t)
			real := filepath.Join(d, "real")
			os.WriteFile(real, make([]byte, KeyLength), 0o600)
			l := filepath.Join(d, "link")
			os.Symlink(real, l)
			return l
		}, ErrKeyNotRegular},
		{"directory instead of file", func(t *testing.T) string {
			p := filepath.Join(keyDir(t), "k")
			os.Mkdir(p, 0o700)
			return p
		}, ErrKeyNotRegular},
		{"too short", func(t *testing.T) string {
			p := filepath.Join(keyDir(t), "k")
			os.WriteFile(p, make([]byte, KeyLength-1), 0o600)
			return p
		}, ErrKeyLength},
		{"too long", func(t *testing.T) string {
			p := filepath.Join(keyDir(t), "k")
			os.WriteFile(p, make([]byte, KeyLength+1), 0o600)
			return p
		}, ErrKeyLength},
		{"empty", func(t *testing.T) string {
			p := filepath.Join(keyDir(t), "k")
			os.WriteFile(p, nil, 0o600)
			return p
		}, ErrKeyLength},
		{"group-writable directory", func(t *testing.T) string {
			d := keyDir(t)
			os.Chmod(d, 0o770)
			p := filepath.Join(d, "k")
			os.WriteFile(p, make([]byte, KeyLength), 0o600)
			return p
		}, ErrKeyDir},
		{"missing file", func(t *testing.T) string {
			return filepath.Join(keyDir(t), "missing")
		}, os.ErrNotExist},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := LoadKeyFile(c.setup(t))
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestSecretNeverPrinted(t *testing.T) {
	raw := []byte("0123456789abcdef0123456789abcdef")
	s := NewSecret(append([]byte(nil), raw...))
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	log.Info("loaded", "key", s, "wrapped", struct{ K Secret }{s})
	j, _ := json.Marshal(map[string]any{"k": s})
	out := strings.Join([]string{
		fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x %X %d", s, s, s, s, s, s, s, s),
		fmt.Sprintf("%v", struct{ K Secret }{s}), string(j), buf.String(),
	}, "\n")
	for _, leak := range []string{string(raw), hex.EncodeToString(raw), base64.StdEncoding.EncodeToString(raw), "48 49 50"} {
		if strings.Contains(out, leak) {
			t.Fatalf("secret leaked as %q in:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, redacted) {
		t.Fatal("redaction marker missing")
	}
	s.Zero()
	if !bytes.Equal(s.Bytes(), make([]byte, len(raw))) {
		t.Fatal("Zero did not clear the secret")
	}
}
