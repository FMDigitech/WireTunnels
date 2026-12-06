// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package main

// The recovery kit (PROGETTO-WTD.md 12, point 12): what export-kit prints must be enough to
// bring the networks up on another server, and import-kit must change nothing unless it is.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func wtdPiped(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		return o.String(), e.String(), ee.ExitCode()
	}
	return o.String(), e.String(), 0
}

// installWithNetworks is a stopped installation holding two networks.
func installWithNetworks(t *testing.T) install {
	t.Helper()
	in := initInstall(t)
	_, stop := serve(t, in)
	for _, body := range []string{
		`{"name":"Home","subnet":"10.66.0.0/24","listen_port":51820,"endpoint_host":"vpn.example.org"}`,
		`{"name":"Work","subnet":"10.67.0.0/24","listen_port":51821,"endpoint_host":"vpn.example.org"}`,
	} {
		stdout, stderr, code := wtdPiped(t, body, "api", "-config", in.cfg, "POST", "/v1/networks")
		if code != 0 {
			t.Fatalf("creating a network (%d): %s %s", code, stdout, stderr)
		}
	}
	stop()
	return in
}

func networkKeys(t *testing.T, in install) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(filepath.Dir(in.key), "net-*.key"))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, p := range paths {
		keys[filepath.Base(p)] = mustRead(t, p)
	}
	return keys
}

func exportKit(t *testing.T, in install) string {
	t.Helper()
	kit, stderr, code := wtdPiped(t, "", "export-kit", "-config", in.cfg)
	if code != 0 {
		t.Fatalf("export-kit (%d): %s", code, stderr)
	}
	assertNoKeyInLogs(t, in, stderr)
	return kit
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRecoveryKitRebuildsTheNetworksOnAnotherServer(t *testing.T) {
	old := installWithNetworks(t)
	kit := exportKit(t, old)
	if got := strings.Count(kit, "\nnetkey="); got != 2 {
		t.Fatalf("the kit holds %d network keys, want 2", got)
	}
	if !strings.HasPrefix(kit, "key=") || !strings.HasSuffix(kit, "\nend=ok\n") {
		t.Fatal("the kit does not start with key= and end with end=ok")
	}

	fresh := initInstall(t)
	replacedKey := mustRead(t, fresh.key)
	stdout, stderr, code := wtdPiped(t, kit, "import-kit", "-config", fresh.cfg)
	if code != 0 || !strings.Contains(stdout, "restore=ok") {
		t.Fatalf("import-kit (%d): %s %s", code, stdout, stderr)
	}

	if mustRead(t, fresh.key) != mustRead(t, old.key) {
		t.Fatal("the store key was not restored")
	}
	want, got := networkKeys(t, old), networkKeys(t, fresh)
	for name, key := range want {
		if got[name] != key {
			t.Fatalf("network key %s was not restored", name)
		}
		st, err := os.Stat(filepath.Join(filepath.Dir(fresh.key), name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("network key %s: mode %v", name, st.Mode().Perm())
		}
	}
	// The replaced key stays next to the replaced store, so a mistaken restore can be undone.
	aside, _ := filepath.Glob(filepath.Join(fresh.dir, "backups", "replaced-*.key"))
	if len(aside) != 1 || mustRead(t, aside[0]) != replacedKey {
		t.Fatalf("the replaced key was not kept: %v", aside)
	}

	_, stop := serve(t, fresh)
	defer stop()
	out, stderr, code := wtdPiped(t, "", "api", "-config", fresh.cfg, "GET", "/v1/networks")
	if code != 0 || !strings.Contains(out, `"Home"`) || !strings.Contains(out, `"Work"`) {
		t.Fatalf("networks after the restore (%d): %s %s", code, out, stderr)
	}
}

func TestExportKitRefusesWhenANetworkKeyIsMissing(t *testing.T) {
	in := installWithNetworks(t)
	for name := range networkKeys(t, in) {
		if err := os.Remove(filepath.Join(filepath.Dir(in.key), name)); err != nil {
			t.Fatal(err)
		}
		break
	}
	stdout, stderr, code := wtdPiped(t, "", "export-kit", "-config", in.cfg)
	if code == 0 || stdout != "" {
		t.Fatalf("an incomplete kit was printed (%d): %q %s", code, stdout, stderr)
	}
}

func TestImportKitChangesNothingWhenTheKitIsIncomplete(t *testing.T) {
	old := installWithNetworks(t)
	kit := exportKit(t, old)
	lines := strings.SplitAfter(kit, "\n")
	without := func(prefix string, only int) string {
		var out []string
		dropped := 0
		for _, l := range lines {
			if strings.HasPrefix(l, prefix) && dropped < only {
				dropped++
				continue
			}
			out = append(out, l)
		}
		return strings.Join(out, "")
	}
	var netLines []string
	for _, l := range lines {
		if strings.HasPrefix(l, "netkey=") {
			netLines = append(netLines, strings.TrimSpace(l))
		}
	}
	if len(netLines) != 2 {
		t.Fatalf("the kit holds %d network keys, want 2", len(netLines))
	}
	// The second network is given the first one's key.
	first := netLines[0][strings.LastIndex(netLines[0], ":")+1:]
	swapped := strings.Replace(kit, netLines[1], netLines[1][:strings.LastIndex(netLines[1], ":")+1]+first, 1)
	otherKey := exportKit(t, initInstall(t))
	otherKey = otherKey[:strings.Index(otherKey, "\n")+1]

	fresh := initInstall(t)
	key, db := mustRead(t, fresh.key), mustRead(t, fresh.db)
	for name, bad := range map[string]string{
		"no network keys (a kit made before they were included)": without("netkey=", 2),
		"one network key missing":                                without("netkey=", 1),
		"the wrong key for a network":                            swapped,
		"no store key":                                           without("key=", 1),
		"no backup":                                              without("backup=", 1),
		"a store key that does not open the backup":              otherKey + without("key=", 1),
		"cut before the end":                                     without("end=", 1),
		"empty":                                                  "",
	} {
		stdout, stderr, code := wtdPiped(t, bad, "import-kit", "-config", fresh.cfg)
		if code == 0 || strings.Contains(stdout, "restore=ok") {
			t.Fatalf("%s: accepted (%d) %s %s", name, code, stdout, stderr)
		}
		if mustRead(t, fresh.key) != key || mustRead(t, fresh.db) != db || len(networkKeys(t, fresh)) != 0 {
			t.Fatalf("%s: the server was changed", name)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(fresh.dir, "backups", "kit-import*")); len(left) != 0 {
		t.Fatalf("staged files left behind: %v", left)
	}
}
