// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"wtd/internal/config"
	"wtd/internal/secrets"
	"wtd/internal/store"
)

// Maintenance commands for installation and updates (PROGETTO-WTD.md 9, stage T6). They run
// while wtd is stopped: they take the data directory lock, so they refuse to touch a store
// that a running wtd is using.

// BackupsDir is where backups go, inside the data directory.
func BackupsDir(cfg *config.Config) string { return filepath.Join(cfg.DataDir, "backups") }

// Start initialises the installation on first run, then serves. It is the entry point of the
// container image, so a new volume needs no separate step.
func Start(ctx context.Context, cfg *config.Config, version string, log *slog.Logger) error {
	if _, err := os.Lstat(cfg.StorePath()); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(cfg.KeyFile); err == nil {
			// A key without a store is suspicious (a restore gone wrong?): never generate a new
			// key over it, and never create an empty store that would hide the problem.
			return fmt.Errorf("the key %s exists but the store %s does not: restore the store, or remove the key if this is really a new installation", cfg.KeyFile, cfg.StorePath())
		}
		log.Info("first start: creating the key and the store")
		if err := Init(ctx, cfg, log); err != nil {
			return err
		}
	}
	return Serve(ctx, cfg, version, log, nil)
}

// Backup writes a verified backup named <name>-<time>.db in the backups directory and keeps
// only the newest keep backups with that name (0 keeps all). It returns the path.
func Backup(ctx context.Context, cfg *config.Config, name string, keep int, log *slog.Logger) (string, error) {
	if !validName(name) {
		return "", fmt.Errorf("backup name %q: use letters, digits and - only", name)
	}
	syscall.Umask(0o077)
	s, unlock, err := openOffline(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer unlock()
	defer s.Close()
	dir := BackupsDir(cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := checkPrivateDir(dir); err != nil {
		return "", fmt.Errorf("%w: %s", err, dir)
	}
	dst := filepath.Join(dir, name+"-"+time.Now().UTC().Format("20060102T150405.000Z")+".db")
	if err := s.Backup(ctx, dst); err != nil {
		return "", err
	}
	v, _ := s.SchemaVersion(ctx)
	log.Info("backup written", "path", dst, "schema", v)
	if keep > 0 {
		prune(dir, name, keep, log)
	}
	return dst, nil
}

func validName(n string) bool {
	if n == "" || len(n) > 40 {
		return false
	}
	for _, r := range n {
		if !(r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

func prune(dir, name string, keep int, log *slog.Logger) {
	matches, _ := filepath.Glob(filepath.Join(dir, name+"-*.db"))
	sort.Strings(matches) // the timestamp sorts in time order
	for len(matches) > keep {
		if err := os.Remove(matches[0]); err != nil {
			log.Warn("removing an old backup failed", "path", matches[0], "error", err)
		} else {
			log.Info("old backup removed", "path", matches[0])
		}
		matches = matches[1:]
	}
}

// Restore replaces the store with a backup after verifying it with the current key. The store
// being replaced is moved into the backups directory, not deleted.
func Restore(ctx context.Context, cfg *config.Config, from string, log *slog.Logger) error {
	syscall.Umask(0o077)
	if err := checkPrivateDir(cfg.DataDir); err != nil {
		return fmt.Errorf("%w: %s", err, cfg.DataDir)
	}
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	key, err := secrets.LoadKeyFile(cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("encryption key %s: %w", cfg.KeyFile, err)
	}
	defer key.Zero()
	dir := BackupsDir(cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	v, err := store.Restore(ctx, cfg.StorePath(), from, key, dir)
	if err != nil {
		return err
	}
	log.Info("store restored from a backup", "from", from, "schema", v)
	log.Warn("peers revoked after this backup was made are active again: check the revocations made since then")
	return nil
}

// openOffline opens the store with the data directory locked.
func openOffline(ctx context.Context, cfg *config.Config) (*store.Store, func(), error) {
	if err := checkPrivateDir(cfg.DataDir); err != nil {
		return nil, nil, fmt.Errorf("%w: %s", err, cfg.DataDir)
	}
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return nil, nil, err
	}
	key, err := secrets.LoadKeyFile(cfg.KeyFile)
	if err != nil {
		lock.Close()
		return nil, nil, fmt.Errorf("encryption key %s: %w", cfg.KeyFile, err)
	}
	s, err := store.Open(ctx, cfg.StorePath(), key)
	key.Zero()
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	return s, func() { lock.Close() }, nil
}

// Healthcheck asks the running wtd for /v1/health on the local address. It is the container
// HEALTHCHECK: no curl needed in the image.
func Healthcheck(ctx context.Context, cfg *config.Config) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+cfg.APIListen+"/v1/health", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("wtd is not answering on %s: %w", cfg.APIListen, err)
	}
	defer resp.Body.Close()
	var h struct {
		Status  string            `json:"status"`
		Version string            `json:"version"`
		Checks  map[string]string `json:"checks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return "", fmt.Errorf("unexpected health answer: %w", err)
	}
	var parts []string
	for k, v := range h.Checks {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	line := fmt.Sprintf("%s version=%s %s", h.Status, h.Version, strings.Join(parts, " "))
	if resp.StatusCode != 200 || h.Status != "ok" {
		return line, errors.New("wtd is degraded: " + line)
	}
	return line, nil
}

// API sends one request to the local control socket and copies the answer to out. It is how the
// app, over SSH and `docker compose exec`, talks to a wtd whose image has no curl. The body, if
// any, comes from in. It returns the HTTP status.
func API(ctx context.Context, cfg *config.Config, method, path string, in io.Reader, out io.Writer) (int, error) {
	switch method {
	case "GET", "POST", "PATCH", "DELETE":
	default:
		return 0, fmt.Errorf("method %q: use GET, POST, PATCH or DELETE", method)
	}
	if !strings.HasPrefix(path, "/v1/") {
		return 0, fmt.Errorf("path %q must start with /v1/", path)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", cfg.ControlSocket)
	}}}
	var body io.Reader
	if method != "GET" && in != nil {
		b, err := io.ReadAll(io.LimitReader(in, 64<<10))
		if err != nil {
			return 0, err
		}
		if len(b) > 0 {
			body = bytes.NewReader(b)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://wtd"+path, body)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, fmt.Errorf("wtd is not answering on %s: %w", cfg.ControlSocket, err)
	}
	defer resp.Body.Close()
	_, err = io.Copy(out, resp.Body)
	return resp.StatusCode, err
}
