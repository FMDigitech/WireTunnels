// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package main

// End-to-end tests of the real binary against the T0 acceptance criteria (PROGETTO-WTD.md 13):
// wtd starts and answers on /v1/health; it refuses wrong key permissions, a missing key and a
// different key; it refuses an altered store; the key never appears in the logs.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

var binary string

func TestMain(m *testing.M) {
	// WTD_BINARY runs the tests against an already built binary (for example on a machine
	// without Go, with a test binary from `go test -c`).
	if b := os.Getenv("WTD_BINARY"); b != "" {
		binary = b
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "wtd-e2e-")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "wtd")
	out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type install struct {
	dir, cfg, key, db, sock string
}

func newInstall(t *testing.T) install {
	t.Helper()
	root := t.TempDir()
	in := install{dir: filepath.Join(root, "data"), cfg: filepath.Join(root, "wtd.json")}
	in.key = filepath.Join(in.dir, "keys", "store.key")
	in.db = filepath.Join(in.dir, "wtd.db")
	// Unix socket paths are limited to about 100 characters: keep it short, outside TempDir.
	sockDir, err := os.MkdirTemp("/tmp", "wtds")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	in.sock = filepath.Join(sockDir, "c.sock")
	cfg := fmt.Sprintf(`{"data_dir": %q, "api_listen": "127.0.0.1:0", "log_level": "debug", "control_socket": %q}`, in.dir, in.sock)
	if err := os.WriteFile(in.cfg, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return in
}

func wtd(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(binary, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return string(out), ee.ExitCode()
		}
		t.Fatal(err)
	}
	return string(out), 0
}

func initInstall(t *testing.T) install {
	t.Helper()
	in := newInstall(t)
	out, code := wtd(t, "init", "-config", in.cfg)
	if code != 0 {
		t.Fatalf("init failed (%d): %s", code, out)
	}
	assertNoKeyInLogs(t, in, out)
	return in
}

// keyForms are the ways the key could leak into text.
func keyForms(t *testing.T, in install) []string {
	t.Helper()
	k, err := os.ReadFile(in.key)
	if err != nil {
		t.Fatal(err)
	}
	return []string{
		string(k), hex.EncodeToString(k), strings.ToUpper(hex.EncodeToString(k)),
		base64.StdEncoding.EncodeToString(k), base64.RawURLEncoding.EncodeToString(k),
		strings.Trim(fmt.Sprint(k), "[]"),
	}
}

func assertNoKeyInLogs(t *testing.T, in install, logs string) {
	t.Helper()
	for _, f := range keyForms(t, in) {
		if strings.Contains(logs, f) {
			t.Fatalf("the key appears in the logs:\n%s", logs)
		}
	}
}

// serve starts `wtd serve`, waits for the API address and returns it with a stop function that
// sends SIGTERM and returns the exit code and all logs.
func serve(t *testing.T, in install) (string, func() (int, string)) {
	t.Helper()
	return runLong(t, in, "serve")
}

// runLong starts a long-running command (serve or start) like serve does.
func runLong(t *testing.T, in install, command string) (string, func() (int, string)) {
	t.Helper()
	cmd := exec.Command(binary, command, "-config", in.cfg)
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	addrc := make(chan string, 1)
	done := make(chan struct{})
	re := regexp.MustCompile(`"msg":"API listening","addr":"([^"]+)"`)
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			logs.WriteString(sc.Text() + "\n")
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				addrc <- m[1]
			}
		}
		close(done)
	}()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait(); pw.Close() }()
	var addr string
	select {
	case addr = <-addrc:
	case err := <-exited:
		<-done
		t.Fatalf("wtd serve exited early (%v):\n%s", err, logs.String())
	case <-time.After(20 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("wtd serve did not start:\n%s", logs.String())
	}
	stop := func() (int, string) {
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(15 * time.Second):
			cmd.Process.Kill()
			<-exited
		}
		<-done
		return cmd.ProcessState.ExitCode(), logs.String()
	}
	return addr, stop
}

func TestServeHealthAndCleanStop(t *testing.T) {
	in := initInstall(t)
	addr, stop := serve(t, in)
	resp, err := http.Get("http://" + addr + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	var h struct {
		Status, Version string
		Checks          map[string]string
	}
	json.NewDecoder(resp.Body).Decode(&h)
	resp.Body.Close()
	if resp.StatusCode != 200 || h.Status != "ok" || h.Checks["store"] != "ok" {
		t.Fatalf("health: %d %+v", resp.StatusCode, h)
	}
	if r, _ := http.Get("http://" + addr + "/v1/nothing"); r == nil || r.StatusCode != 404 {
		t.Fatalf("unknown path not 404")
	}
	code, logs := stop()
	if code != 0 {
		t.Fatalf("exit code %d after SIGTERM:\n%s", code, logs)
	}
	assertNoKeyInLogs(t, in, logs)
}

func TestSecondInstanceRefused(t *testing.T) {
	in := initInstall(t)
	_, stop := serve(t, in)
	defer stop()
	out, code := wtd(t, "serve", "-config", in.cfg)
	if code == 0 || !strings.Contains(out, "another wtd process") {
		t.Fatalf("second instance not refused (%d): %s", code, out)
	}
}

func TestInitRefusesExisting(t *testing.T) {
	in := initInstall(t)
	out, code := wtd(t, "init", "-config", in.cfg)
	if code == 0 || !strings.Contains(out, "already exists") {
		t.Fatalf("second init not refused (%d): %s", code, out)
	}
}

func TestServeRefusals(t *testing.T) {
	cases := []struct {
		name   string
		break_ func(t *testing.T, in install)
		want   string
	}{
		{"key readable by group", func(t *testing.T, in install) { os.Chmod(in.key, 0o640) }, "permissions are too open"},
		{"key missing", func(t *testing.T, in install) { os.Remove(in.key) }, "no such file"},
		{"key replaced by a symbolic link", func(t *testing.T, in install) {
			os.Rename(in.key, in.key+".real")
			os.Symlink(in.key+".real", in.key)
		}, "symbolic link"},
		{"different key", func(t *testing.T, in install) {
			b := make([]byte, 32)
			for i := range b {
				b[i] = byte(i * 7)
			}
			os.WriteFile(in.key, b, 0o600)
		}, "does not match the store"},
		{"store altered", func(t *testing.T, in install) {
			b, _ := os.ReadFile(in.db)
			b[len(b)/2] ^= 0xff
			os.WriteFile(in.db, b, 0o600)
		}, "damaged"},
		{"store readable by others", func(t *testing.T, in install) { os.Chmod(in.db, 0o644) }, "accessible by other users"},
		{"data directory readable by others", func(t *testing.T, in install) { os.Chmod(in.dir, 0o755) }, "mode 0700"},
		{"store missing", func(t *testing.T, in install) { os.Remove(in.db) }, "run `wtd init` first"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := initInstall(t)
			forms := keyForms(t, in) // read before breaking the key
			c.break_(t, in)
			out, code := wtd(t, "serve", "-config", in.cfg)
			if code == 0 {
				t.Fatalf("wtd started anyway:\n%s", out)
			}
			if !strings.Contains(out, c.want) {
				t.Fatalf("message does not say %q:\n%s", c.want, out)
			}
			for _, f := range forms {
				if strings.Contains(out, f) {
					t.Fatalf("the key appears in the logs:\n%s", out)
				}
			}
		})
	}
}

func TestConfigRejectsNonLoopback(t *testing.T) {
	in := newInstall(t)
	os.WriteFile(in.cfg, []byte(fmt.Sprintf(`{"data_dir": %q, "api_listen": "0.0.0.0:8640", "control_socket": %q}`, in.dir, in.sock)), 0o600)
	out, code := wtd(t, "init", "-config", in.cfg)
	if code == 0 || !strings.Contains(out, "only loopback") {
		t.Fatalf("non-loopback listen accepted (%d): %s", code, out)
	}
}

func TestConfigRejectsUnknownField(t *testing.T) {
	in := newInstall(t)
	os.WriteFile(in.cfg, []byte(fmt.Sprintf(`{"data_dir": %q, "key": "secret", "control_socket": %q}`, in.dir, in.sock)), 0o600)
	out, code := wtd(t, "init", "-config", in.cfg)
	if code == 0 || !strings.Contains(out, "unknown field") {
		t.Fatalf("unknown field accepted (%d): %s", code, out)
	}
}

func TestUsage(t *testing.T) {
	if _, code := wtd(t); code != 2 {
		t.Fatalf("no arguments: exit %d, want 2", code)
	}
	if out, code := wtd(t, "version"); code != 0 || !strings.HasPrefix(out, "wtd ") {
		t.Fatalf("version: %d %q", code, out)
	}
	if _, code := wtd(t, "serve"); code != 2 {
		t.Fatalf("serve without -config: exit %d, want 2", code)
	}
}

// control calls the management API on the control socket.
func control(t *testing.T, in install, method, path, body string) (int, string) {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", in.sock)
	}}}
	req, _ := http.NewRequest(method, "http://wtd"+path, strings.NewReader(body))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func networkCount(t *testing.T, in install) int {
	_, body := control(t, in, "GET", "/v1/networks", "")
	var out struct{ Networks []any }
	json.Unmarshal([]byte(body), &out)
	return len(out.Networks)
}

// T6: backup, restore and health from the command line, as the update procedure uses them.
func TestBackupRestoreHealthcheck(t *testing.T) {
	in := initInstall(t)
	addr, stop := serve(t, in)
	// healthcheck reads api_listen from its configuration: give it the real address.
	hc := filepath.Join(filepath.Dir(in.cfg), "hc.json")
	os.WriteFile(hc, []byte(fmt.Sprintf(`{"data_dir": %q, "api_listen": %q, "control_socket": %q}`, in.dir, addr, in.sock)), 0o600)
	if out, code := wtd(t, "healthcheck", "-config", hc); code != 0 || !strings.HasPrefix(out, "ok version=") {
		t.Fatalf("healthcheck: %d %s", code, out)
	}
	if code, body := control(t, in, "POST", "/v1/networks", `{"name":"a","subnet":"10.66.0.0/24","listen_port":51820,"endpoint_host":"h"}`); code != 201 {
		t.Fatalf("network: %d %s", code, body)
	}
	if runtime.GOOS != "linux" {
		// No engine here: the network cannot be applied, and health says so.
		if out, code := wtd(t, "healthcheck", "-config", hc); code != 1 || !strings.Contains(out, "degraded") {
			t.Fatalf("degraded healthcheck: %d %s", code, out)
		}
	}
	// A backup needs wtd stopped.
	if out, code := wtd(t, "backup", "-config", in.cfg); code == 0 || !strings.Contains(out, "another wtd process") {
		t.Fatalf("backup while running: %d %s", code, out)
	}
	stop()
	if out, code := wtd(t, "healthcheck", "-config", hc); code != 1 || !strings.Contains(out, "not answering") {
		t.Fatalf("healthcheck with wtd stopped: %d %s", code, out)
	}

	var first string
	for i := 0; i < 3; i++ {
		out, code := wtd(t, "backup", "-config", in.cfg, "-name", "pre-update", "-keep", "2")
		if code != 0 {
			t.Fatalf("backup: %d %s", code, out)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		path := lines[len(lines)-1]
		if i == 1 {
			first = path
		}
		assertNoKeyInLogs(t, in, out)
		time.Sleep(5 * time.Millisecond)
	}
	got, _ := filepath.Glob(filepath.Join(in.dir, "backups", "pre-update-*.db"))
	if len(got) != 2 {
		t.Fatalf("%d backups kept, want 2: %v", len(got), got)
	}
	if _, err := os.Stat(first); err != nil {
		t.Fatalf("backup %s missing: %v", first, err)
	}

	// A change after the backup, then the restore takes it back.
	_, stop = serve(t, in)
	control(t, in, "POST", "/v1/networks", `{"name":"b","subnet":"10.67.0.0/24","listen_port":51821,"endpoint_host":"h"}`)
	if n := networkCount(t, in); n != 2 {
		t.Fatalf("%d networks before restore", n)
	}
	if out, code := wtd(t, "restore", "-config", in.cfg, "-from", first); code == 0 {
		t.Fatalf("restore while running succeeded: %s", out)
	}
	stop()
	out, code := wtd(t, "restore", "-config", in.cfg, "-from", first)
	if code != 0 || !strings.Contains(out, "revoked after this backup") {
		t.Fatalf("restore: %d %s", code, out)
	}
	assertNoKeyInLogs(t, in, out)
	_, stop = serve(t, in)
	if n := networkCount(t, in); n != 1 {
		t.Fatalf("%d networks after restore, want 1", n)
	}
	stop()
	if es, _ := filepath.Glob(filepath.Join(in.dir, "backups", "replaced-*.db")); len(es) != 1 {
		t.Fatalf("replaced store not kept: %v", es)
	}
	if out, code := wtd(t, "restore", "-config", in.cfg); code != 2 {
		t.Fatalf("restore without -from: %d %s", code, out)
	}
}

func TestStart(t *testing.T) {
	in := newInstall(t)
	_, stop := runLong(t, in, "start")
	if code, logs := stop(); code != 0 || !strings.Contains(logs, "first start") {
		t.Fatalf("first start: %d\n%s", code, logs)
	}
	// The second start only serves.
	_, stop = runLong(t, in, "start")
	if code, logs := stop(); code != 0 || strings.Contains(logs, "first start") {
		t.Fatalf("second start: %d\n%s", code, logs)
	}
	// A key without a store is never "fixed" by creating a new store.
	os.Remove(in.db)
	if out, code := wtd(t, "start", "-config", in.cfg); code != 1 || !strings.Contains(out, "exists but the store") {
		t.Fatalf("key without store: %d %s", code, out)
	}
	if _, err := os.Stat(in.db); err == nil {
		t.Fatal("a new store was created next to an existing key")
	}
}

// The app reaches the control socket through `wtd api` (the release image has no curl).
func TestAPICommand(t *testing.T) {
	in := initInstall(t)
	_, stop := serve(t, in)
	defer stop()
	call := func(stdin string, args ...string) (string, int) {
		cmd := exec.Command(binary, append([]string{"api", "-config", in.cfg}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if ee, ok := err.(*exec.ExitError); ok {
			return string(out), ee.ExitCode()
		}
		return string(out), 0
	}
	out, code := call(`{"name":"home","subnet":"10.66.0.0/24","listen_port":51820,"endpoint_host":"vpn.example.org"}`, "POST", "/v1/networks")
	if code != 0 || !strings.Contains(out, `"interface":"wtd0"`) {
		t.Fatalf("POST: %d %s", code, out)
	}
	if out, code := call("", "GET", "/v1/networks"); code != 0 || !strings.Contains(out, `"name":"home"`) {
		t.Fatalf("GET: %d %s", code, out)
	}
	// An error answer exits 1 but still prints the message, for the app to show.
	if out, code := call(`{"name":"home","subnet":"10.67.0.0/24","listen_port":51821,"endpoint_host":"h"}`, "POST", "/v1/networks"); code != 1 || !strings.Contains(out, "already exists") {
		t.Fatalf("conflict: %d %s", code, out)
	}
	for _, args := range [][]string{{"PUT", "/v1/networks"}, {"GET", "/etc/passwd"}, {"GET"}} {
		if _, code := call("", args...); code == 0 {
			t.Errorf("%v accepted", args)
		}
	}
}
