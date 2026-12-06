// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "wtd.json")
	os.WriteFile(p, []byte(body), 0o600)
	return p
}

func TestDefaults(t *testing.T) {
	p := write(t, `{"data_dir": "data"}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(p)
	if c.DataDir != filepath.Join(dir, "data") || c.KeyFile != filepath.Join(dir, "data", "keys", "store.key") {
		t.Fatalf("paths: %+v", c)
	}
	if c.APIListen != DefaultAPIListen || c.LogLevel != "info" || c.IntegrityCheckInterval.Duration != DefaultInterval {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestInvalid(t *testing.T) {
	for body, want := range map[string]string{
		`{}`: "data_dir is required",
		`{"data_dir": "d", "api_listen": "192.168.1.2:1"}`:    "only loopback",
		`{"data_dir": "d", "log_level": "loud"}`:              "log_level",
		`{"data_dir": "d", "integrity_check_interval": "1s"}`: "at least",
		`{"data_dir": "d", "integrity_check_interval": 5}`:    "strings",
		`{"data_dir": "d", "store_key": "0011"}`:              "unknown field",
	} {
		_, err := Load(write(t, body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", body, err, want)
		}
	}
	c, err := Load(write(t, `{"data_dir": "d", "integrity_check_interval": "30m", "api_listen": "[::1]:9"}`))
	if err != nil || c.IntegrityCheckInterval.Duration != 30*time.Minute {
		t.Fatalf("%+v %v", c, err)
	}
}
