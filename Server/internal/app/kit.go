// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package app

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"wtd/internal/config"
	"wtd/internal/domain"
	"wtd/internal/secrets"
	"wtd/internal/store"
	"wtd/internal/wgengine"
)

// The recovery kit (PROGETTO-WTD.md 12, point 12) is what rebuilds a server elsewhere: the
// store key, a verified backup, and the private key of every network, which lives in its own
// file outside the store. It is printed as lines of text, each value in base64:
//
//	key=<store key>
//	backup=<store backup, encrypted with that key>
//	netkey=<network id>:<server private key>      one for each network
//	end=ok
//
// The app seals it with the user's passphrase. Both commands run with wtd stopped.

// maxKit bounds what import-kit reads.
const maxKit = 256 << 20

// ExportKit writes the recovery kit to out. Nothing is written unless it is complete.
func ExportKit(ctx context.Context, cfg *config.Config, out io.Writer, log *slog.Logger) error {
	path, err := Backup(ctx, cfg, "kit", 3, log)
	if err != nil {
		return err
	}
	key, err := secrets.LoadKeyFile(cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("encryption key %s: %w", cfg.KeyFile, err)
	}
	defer key.Zero()
	// The networks are those of the backup, so the kit is consistent with it.
	networks, err := networksIn(ctx, path, key)
	if err != nil {
		return err
	}
	backup, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var kit bytes.Buffer
	defer func() { secrets.Zero(kit.Bytes()) }()
	enc := base64.StdEncoding
	fmt.Fprintf(&kit, "key=%s\nbackup=%s\n", enc.EncodeToString(key.Bytes()), enc.EncodeToString(backup))
	for _, n := range networks {
		k, err := secrets.LoadKeyFile(filepath.Join(filepath.Dir(cfg.KeyFile), domain.NetworkKeyFile(n.ID)))
		if err != nil {
			return fmt.Errorf("the key of network %q: %w", n.Name, err)
		}
		err = matches(n, k)
		if err == nil {
			fmt.Fprintf(&kit, "netkey=%s:%s\n", n.ID, enc.EncodeToString(k.Bytes()))
		}
		k.Zero()
		if err != nil {
			return err
		}
	}
	kit.WriteString("end=ok\n")
	_, err = out.Write(kit.Bytes())
	return err
}

type kitContents struct {
	key    secrets.Secret
	backup []byte
	nets   map[string]secrets.Secret
}

func (k *kitContents) zero() {
	k.key.Zero()
	for _, s := range k.nets {
		s.Zero()
	}
}

func parseKit(in io.Reader) (*kitContents, error) {
	k := &kitContents{nets: map[string]secrets.Secret{}}
	decode := func(what, value string) ([]byte, error) {
		b, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("the recovery kit's %s is not base64", what)
		}
		return b, nil
	}
	sc := bufio.NewScanner(io.LimitReader(in, maxKit))
	sc.Buffer(make([]byte, 64<<10), maxKit)
	complete := false
	for sc.Scan() {
		name, value, _ := strings.Cut(sc.Text(), "=")
		switch name {
		case "key":
			b, err := decode("key", value)
			if err != nil {
				return k, err
			}
			k.key = secrets.NewSecret(b)
		case "backup":
			b, err := decode("backup", value)
			if err != nil {
				return k, err
			}
			k.backup = b
		case "netkey":
			id, encoded, _ := strings.Cut(value, ":")
			b, err := decode("network key", encoded)
			if err != nil {
				return k, err
			}
			k.nets[id] = secrets.NewSecret(b)
		case "end":
			complete = value == "ok"
		}
	}
	if err := sc.Err(); err != nil {
		return k, fmt.Errorf("reading the recovery kit: %w", err)
	}
	switch {
	case k.key.Len() != secrets.KeyLength:
		return k, errors.New("the recovery kit has no store key")
	case len(k.backup) == 0:
		return k, errors.New("the recovery kit has no backup")
	case !complete:
		return k, errors.New("the recovery kit is incomplete")
	}
	return k, nil
}

// ImportKit replaces this server's data with the kit read from in. Everything is checked
// before anything changes: the key opens the backup, and every network of the backup has the
// private key that matches its public key. What is replaced (store and store key) is moved
// into the backups directory, not deleted.
func ImportKit(ctx context.Context, cfg *config.Config, in io.Reader, log *slog.Logger) error {
	syscall.Umask(0o077)
	if err := checkPrivateDir(cfg.DataDir); err != nil {
		return fmt.Errorf("%w: %s", err, cfg.DataDir)
	}
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer lock.Close()

	kit, err := parseKit(in)
	defer kit.zero()
	if err != nil {
		return err
	}
	dir := BackupsDir(cfg)
	keysDir := filepath.Dir(cfg.KeyFile)
	for _, d := range []string{dir, keysDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := checkPrivateDir(d); err != nil {
			return fmt.Errorf("%w: %s", err, d)
		}
	}
	staged := filepath.Join(dir, "kit-import.db")
	os.Remove(staged)
	if err := os.WriteFile(staged, kit.backup, 0o600); err != nil {
		return err
	}
	defer func() {
		for _, suf := range []string{"", "-wal", "-shm"} {
			os.Remove(staged + suf)
		}
	}()
	networks, err := networksIn(ctx, staged, kit.key)
	if err != nil {
		return fmt.Errorf("the backup in the recovery kit cannot be restored: %w", err)
	}
	for _, n := range networks {
		k, ok := kit.nets[n.ID]
		if !ok {
			return fmt.Errorf("the recovery kit has no key for network %q: it was made by an older version, make a new one", n.Name)
		}
		if err := matches(n, k); err != nil {
			return err
		}
	}

	// Network keys first: until the store key changes, the current store stays usable.
	for _, n := range networks {
		if err := secrets.ReplaceKeyFile(filepath.Join(keysDir, domain.NetworkKeyFile(n.ID)), kit.nets[n.ID]); err != nil {
			return fmt.Errorf("writing the key of network %q: %w", n.Name, err)
		}
	}
	if old, err := secrets.LoadKeyFile(cfg.KeyFile); err == nil {
		aside := filepath.Join(dir, "replaced-"+time.Now().UTC().Format("20060102T150405Z")+".key")
		err = secrets.ReplaceKeyFile(aside, old)
		old.Zero()
		if err != nil {
			return fmt.Errorf("keeping the current key: %w", err)
		}
	}
	if err := secrets.ReplaceKeyFile(cfg.KeyFile, kit.key); err != nil {
		return fmt.Errorf("writing the store key: %w", err)
	}
	v, err := store.Restore(ctx, cfg.StorePath(), staged, kit.key, dir)
	if err != nil {
		return err
	}
	log.Info("recovery kit restored", "schema", v, "networks", len(networks))
	log.Warn("peers revoked after this kit was made are active again: check the revocations made since then")
	return nil
}

func networksIn(ctx context.Context, backup string, key secrets.Secret) (networks []domain.NetworkIdentity, err error) {
	err = store.View(ctx, backup, key, func(db *sql.DB) error {
		networks, err = domain.NetworkIdentities(ctx, db)
		return err
	})
	return networks, err
}

// matches checks that k is the private key of the network's public key.
func matches(n domain.NetworkIdentity, k secrets.Secret) error {
	pub, err := wgengine.PublicFromPrivate(k)
	if err != nil || pub.String() != n.PublicKey {
		return fmt.Errorf("the key of network %q does not match its public key", n.Name)
	}
	return nil
}
