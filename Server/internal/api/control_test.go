// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"wtd/internal/domain"
	"wtd/internal/netcfg"
	"wtd/internal/reconcile"
	"wtd/internal/secrets"
	"wtd/internal/store"
	"wtd/internal/wgengine"
)

type okHealth struct{}

func (okHealth) StoreOK() bool  { return true }
func (okHealth) EngineOK() bool { return true }

type client struct {
	t *testing.T
	c *http.Client
}

func (c client) do(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://wtd"+path, r)
	resp, err := c.c.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func startControl(t *testing.T) (client, *wgengine.Fake, string) {
	t.Helper()
	syscall.Umask(0o077)
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "keys"), 0o700)
	b := make([]byte, 32)
	rand.Read(b)
	st, err := store.Create(context.Background(), filepath.Join(dir, "wtd.db"), secrets.NewSecret(b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := domain.NewService(st, filepath.Join(dir, "keys"))
	f := wgengine.NewFake()
	rec := reconcile.New(svc, f, &netcfg.Fake{}, 8640, log)
	sockDir, _ := os.MkdirTemp("/tmp", "wtds")
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "c.sock")
	ln, err := ListenControl(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(NewControl(svc, rec, okHealth{}, "test", log))
	srv.ConnContext = ConnContext
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	return client{t, hc}, f, sock
}

func pub(t *testing.T) string {
	k, _ := wgengine.GeneratePrivateKey()
	p, _ := wgengine.PublicFromPrivate(k)
	return p.String()
}

func TestControlFlow(t *testing.T) {
	c, f, sock := startControl(t)
	st, _ := os.Stat(sock)
	if st.Mode().Perm() != 0o600 || st.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode %v", st.Mode())
	}
	code, out := c.do("POST", "/v1/networks", map[string]any{"name": "home", "subnet": "10.66.0.0/24", "listen_port": 51820, "endpoint_host": "vpn.example.org"})
	if code != 201 || out["applied"] != true {
		t.Fatalf("create network: %d %v", code, out)
	}
	netID := out["network"].(map[string]any)["id"].(string)
	key := pub(t)
	code, out = c.do("POST", "/v1/networks/"+netID+"/peers", map[string]any{"name": "Laptop", "public_key": key})
	if code != 201 || out["applied"] != true {
		t.Fatalf("add peer: %d %v", code, out)
	}
	peer := out["peer"].(map[string]any)
	cfg := out["client_config"].(map[string]any)
	if cfg["address"] != "10.66.0.2/32" || cfg["endpoint"] != "vpn.example.org:51820" {
		t.Fatalf("client config %v", cfg)
	}
	if fn, _ := f.Network(netID); len(fn.Peers) != 1 {
		t.Fatal("peer not on the engine after add")
	}
	// Nothing in any answer looks like a private key field.
	for _, path := range []string{"/v1/networks", "/v1/networks/" + netID, "/v1/networks/" + netID + "/peers", "/v1/audit"} {
		_, body := c.do("GET", path, nil)
		b, _ := json.Marshal(body)
		if strings.Contains(strings.ToLower(string(b)), "private") {
			t.Fatalf("%s mentions a private key: %s", path, b)
		}
	}
	code, out = c.do("POST", "/v1/peers/"+peer["id"].(string)+"/revoke", nil)
	if code != 200 || out["applied"] != true || out["peer"].(map[string]any)["state"] != "revoked" {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if fn, _ := f.Network(netID); len(fn.Peers) != 0 {
		t.Fatal("peer still on the engine after revoke returned")
	}
	code, _ = c.do("POST", "/v1/peers/"+peer["id"].(string)+"/resume", nil)
	if code != 409 {
		t.Fatalf("resume after revoke: %d", code)
	}
	_, out = c.do("GET", "/v1/audit", nil)
	ev := out["events"].([]any)
	actor := ev[0].(map[string]any)["actor"].(string)
	if actor != fmt.Sprintf("control-socket uid=%d", os.Getuid()) {
		t.Fatalf("audit actor %q", actor)
	}
}

func TestControlErrors(t *testing.T) {
	c, _, _ := startControl(t)
	cases := []struct {
		method, path string
		body         any
		code         int
	}{
		{"POST", "/v1/networks", map[string]any{"name": "x", "subnet": "bad", "listen_port": 1, "endpoint_host": "h"}, 400},
		{"POST", "/v1/networks", map[string]any{"name": "x", "subnet": "10.1.0.0/24", "listen_port": 1, "endpoint_host": "h", "private_key": "x"}, 400},
		{"POST", "/v1/networks", "not an object", 400},
		{"GET", "/v1/networks/00000000-0000-4000-8000-000000000000", nil, 404},
		{"GET", "/v1/peers/nope", nil, 404},
		{"POST", "/v1/peers/nope/revoke", nil, 404},
		{"DELETE", "/v1/networks", nil, 405},
		{"GET", "/v1/unknown", nil, 404},
	}
	for _, x := range cases {
		code, out := c.do(x.method, x.path, x.body)
		if code != x.code {
			t.Errorf("%s %s: %d %v, want %d", x.method, x.path, code, out, x.code)
		}
		if code >= 400 && code != 405 && out["error"] == nil {
			t.Errorf("%s %s: no error message", x.method, x.path)
		}
	}
	// Two JSON objects in one body are refused.
	req, _ := http.NewRequest("POST", "http://wtd/v1/networks", strings.NewReader(`{"name":"a"}{"name":"b"}`))
	resp, err := c.c.Do(req)
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("two objects: %v %v", err, resp)
	}
}

func TestListenControlRefusesNonSocket(t *testing.T) {
	p := filepath.Join(t.TempDir(), "file")
	os.WriteFile(p, nil, 0o600)
	if _, err := ListenControl(p); err == nil {
		t.Fatal("replaced a regular file")
	}
}
