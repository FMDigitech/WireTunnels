// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package config loads the wtd configuration file. The file is written by the WireTunnels app
// during installation; people are not expected to edit it by hand. It never contains secrets:
// keys live in their own 0600 files.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Config is the content of wtd.json.
type Config struct {
	// DataDir holds the store. It must be 0700 and owned by the user running wtd.
	DataDir string `json:"data_dir"`
	// KeyFile is the store encryption key. Default: <data_dir>/keys/store.key.
	KeyFile string `json:"key_file,omitempty"`
	// APIListen is the local address that serves only /v1/health, without a token, for
	// monitoring on the same machine. Default: 127.0.0.1:8640. Only loopback is accepted: the
	// management API is never on a public address.
	APIListen string `json:"api_listen,omitempty"`
	// NetworkAPIPort is the TCP port of the management API on the server address of each
	// network (e.g. 10.66.0.1:8640), reachable only through the tunnel and only with a token.
	// Default: 8640; -1 turns the network API off.
	NetworkAPIPort int `json:"network_api_port,omitempty"`
	// ControlSocket is the local Unix socket of the management API (mode 0600). It needs no
	// token: whoever can open it can already read the keys. Default: <data_dir>/wtd.sock.
	ControlSocket string `json:"control_socket,omitempty"`
	// LogLevel is debug, info, warn or error. Default: info.
	LogLevel string `json:"log_level,omitempty"`
	// IntegrityCheckInterval is how often the full store integrity check runs. Default: 6h.
	IntegrityCheckInterval Duration `json:"integrity_check_interval,omitempty"`
}

// Duration is a time.Duration written as a string such as "6h" or "30m".
type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("durations are strings such as \"6h\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// Defaults.
const (
	DefaultAPIListen      = "127.0.0.1:8640"
	DefaultNetworkAPIPort = 8640
	DefaultInterval       = 6 * time.Hour
	MinInterval           = time.Minute
)

// Load reads and validates the configuration file. Unknown fields are rejected, so a typo does
// not silently fall back to a default.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the configuration: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("configuration %s: %w", path, err)
	}
	if err := c.normalise(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("configuration %s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) normalise(base string) error {
	if c.DataDir == "" {
		return errors.New("data_dir is required")
	}
	abs := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Join(base, p)
	}
	c.DataDir = abs(c.DataDir)
	if c.KeyFile == "" {
		c.KeyFile = filepath.Join(c.DataDir, "keys", "store.key")
	}
	c.KeyFile = abs(c.KeyFile)
	if c.ControlSocket == "" {
		c.ControlSocket = filepath.Join(c.DataDir, "wtd.sock")
	}
	c.ControlSocket = abs(c.ControlSocket)
	if len(c.ControlSocket) > 100 {
		return fmt.Errorf("control_socket path is too long for a Unix socket (%d characters, at most 100)", len(c.ControlSocket))
	}
	if c.APIListen == "" {
		c.APIListen = DefaultAPIListen
	}
	host, _, err := net.SplitHostPort(c.APIListen)
	if err != nil {
		return fmt.Errorf("api_listen: %w", err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("api_listen %q: only loopback addresses are allowed (the management API is reached through the tunnel)", c.APIListen)
	}
	switch {
	case c.NetworkAPIPort == 0:
		c.NetworkAPIPort = DefaultNetworkAPIPort
	case c.NetworkAPIPort == -1:
		c.NetworkAPIPort = 0 // off
	case c.NetworkAPIPort < 1 || c.NetworkAPIPort > 65535:
		return fmt.Errorf("network_api_port must be between 1 and 65535, or -1 to turn the network API off")
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(c.LogLevel)); err != nil {
		return fmt.Errorf("log_level: %w", err)
	}
	if c.IntegrityCheckInterval.Duration == 0 {
		c.IntegrityCheckInterval.Duration = DefaultInterval
	}
	if c.IntegrityCheckInterval.Duration < MinInterval {
		return fmt.Errorf("integrity_check_interval must be at least %v", MinInterval)
	}
	return nil
}

// Level is the parsed log level.
func (c *Config) Level() slog.Level {
	var lv slog.Level
	lv.UnmarshalText([]byte(c.LogLevel))
	return lv
}

// StorePath is the main store file.
func (c *Config) StorePath() string { return filepath.Join(c.DataDir, "wtd.db") }
