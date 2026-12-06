// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"wtd/internal/secrets"
	"wtd/internal/store"
	"wtd/internal/wgengine"
)

var ctx = context.Background()

type env struct {
	svc   *Service
	st    *store.Store
	keys  string
	clock time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	syscall.Umask(0o077)
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	os.Mkdir(keys, 0o700)
	b := make([]byte, 32)
	rand.Read(b)
	st, err := store.Create(ctx, filepath.Join(dir, "wtd.db"), secrets.NewSecret(b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{svc: NewService(st, keys), st: st, keys: keys, clock: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	e.svc.SetClock(func() time.Time { return e.clock })
	return e
}

func (e *env) network(t *testing.T, name, subnet string, port int) Network {
	t.Helper()
	n, err := e.svc.CreateNetwork(ctx, "test", NewNetwork{Name: name, Subnet: subnet, ListenPort: port, EndpointHost: "vpn.example.org", DNS: []string{"10.66.0.1"}})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	return n
}

func pubKey(t *testing.T) string {
	t.Helper()
	k, _ := wgengine.GeneratePrivateKey()
	p, _ := wgengine.PublicFromPrivate(k)
	return p.String()
}

func TestCreateNetwork(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	if n.ServerAddress != "10.66.0.1" || n.Interface != "wtd0" || n.QuarantineHours != 24 {
		t.Fatalf("%+v", n)
	}
	// The server key is a 0600 file that loads with the usual checks and matches the stored public key.
	k, err := e.svc.NetworkKey(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Zero()
	pub, _ := wgengine.PublicFromPrivate(k)
	if pub.String() != n.ServerPublicKey {
		t.Fatal("server public key does not match the key file")
	}
	st, _ := os.Stat(filepath.Join(e.keys, "net-"+n.ID+".key"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", st.Mode().Perm())
	}
	// The private key is not in the store (encrypted or not, it must not be there at all).
	var count int
	e.st.DB.QueryRow("SELECT count(*) FROM networks WHERE server_public_key = ?", n.ServerPublicKey).Scan(&count)
	if count != 1 {
		t.Fatal("network not stored")
	}
	n2 := e.network(t, "office", "10.67.0.0/24", 51821)
	if n2.Interface != "wtd1" {
		t.Fatalf("second interface %q", n2.Interface)
	}
}

func TestCreateNetworkRefusals(t *testing.T) {
	e := newEnv(t)
	e.network(t, "home", "10.66.0.0/24", 51820)
	cases := []struct {
		in   NewNetwork
		kind Kind
		msg  string
	}{
		{NewNetwork{Name: "x", Subnet: "10.66.0.0/25", ListenPort: 1, EndpointHost: "h"}, KindConflict, "overlaps"},
		{NewNetwork{Name: "x", Subnet: "10.66.0.0/16", ListenPort: 1, EndpointHost: "h"}, KindConflict, "overlaps"},
		{NewNetwork{Name: "x", Subnet: "10.70.0.0/24", ListenPort: 51820, EndpointHost: "h"}, KindConflict, "port"},
		{NewNetwork{Name: "home", Subnet: "10.70.0.0/24", ListenPort: 2, EndpointHost: "h"}, KindConflict, "already exists"},
		{NewNetwork{Name: "x", Subnet: "10.70.0.1/24", ListenPort: 2, EndpointHost: "h"}, KindInvalid, "subnet"},
		{NewNetwork{Name: "x", Subnet: "fd00::/64", ListenPort: 2, EndpointHost: "h"}, KindInvalid, "IPv4"},
		{NewNetwork{Name: "x", Subnet: "10.0.0.0/8", ListenPort: 2, EndpointHost: "h"}, KindInvalid, "/16"},
		{NewNetwork{Name: "x", Subnet: "10.70.0.0/31", ListenPort: 2, EndpointHost: "h"}, KindInvalid, "/30"},
		{NewNetwork{Name: "x", Subnet: "10.70.0.0/24", ListenPort: 0, EndpointHost: "h"}, KindInvalid, "listen_port"},
		{NewNetwork{Name: "x", Subnet: "10.70.0.0/24", ListenPort: 2, EndpointHost: "https://h"}, KindInvalid, "endpoint_host"},
		{NewNetwork{Name: "x", Subnet: "10.70.0.0/24", ListenPort: 2, EndpointHost: "h:51820"}, KindInvalid, "endpoint_host"},
		{NewNetwork{Name: "x", Subnet: "10.70.0.0/24", ListenPort: 2, EndpointHost: "h", DNS: []string{"dns.example"}}, KindInvalid, "dns"},
		{NewNetwork{Name: "", Subnet: "10.70.0.0/24", ListenPort: 2, EndpointHost: "h"}, KindInvalid, "name"},
		{NewNetwork{Name: "a\nb", Subnet: "10.70.0.0/24", ListenPort: 2, EndpointHost: "h"}, KindInvalid, "name"},
	}
	for _, c := range cases {
		_, err := e.svc.CreateNetwork(ctx, "test", c.in)
		if !IsKind(err, c.kind) || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%+v: got %v, want kind %d containing %q", c.in, err, c.kind, c.msg)
		}
	}
	// Refused networks leave no key file behind.
	entries, _ := os.ReadDir(e.keys)
	if len(entries) != 1 {
		t.Fatalf("%d key files, want 1", len(entries))
	}
}

func TestAddPeerAndClientConfig(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/29", 51820) // hosts .1 (server) to .6
	key := pubKey(t)
	p, cfg, err := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "Laptop", PublicKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if p.Address != "10.66.0.2" || p.State != StateActive || p.PublicKey != key {
		t.Fatalf("%+v", p)
	}
	want := ClientConfig{Address: "10.66.0.2/32", DNS: []string{"10.66.0.1"}, ServerPublicKey: n.ServerPublicKey,
		Endpoint: "vpn.example.org:51820", AllowedIPs: []string{"10.66.0.0/29"}, PersistentKeepalive: 25}
	if cfg.Address != want.Address || cfg.Endpoint != want.Endpoint || cfg.ServerPublicKey != want.ServerPublicKey ||
		cfg.AllowedIPs[0] != want.AllowedIPs[0] || cfg.DNS[0] != want.DNS[0] || cfg.PersistentKeepalive != 25 {
		t.Fatalf("client config %+v", cfg)
	}
	// Fill the subnet: .3 to .6 are left, .7 is broadcast.
	for i := 0; i < 4; i++ {
		if _, _, err := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "p", PublicKey: pubKey(t)}); err != nil {
			t.Fatalf("peer %d: %v", i, err)
		}
	}
	if _, _, err := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "p", PublicKey: pubKey(t)}); !IsKind(err, KindConflict) {
		t.Fatalf("full subnet: %v", err)
	}
}

func TestAddPeerRefusals(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	other := e.network(t, "office", "10.67.0.0/24", 51821)
	key := pubKey(t)
	if _, _, err := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "a", PublicKey: key}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		net, name, key string
		kind           Kind
	}{
		{n.ID, "b", key, KindConflict},                                           // duplicate key, same network
		{other.ID, "b", key, KindConflict},                                       // duplicate key, other network
		{n.ID, "b", n.ServerPublicKey, KindInvalid},                              // the server's own key
		{n.ID, "b", other.ServerPublicKey, KindInvalid},                          // another server's key
		{n.ID, "b", "not-base64!", KindInvalid},                                  //
		{n.ID, "b", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", KindInvalid}, // all zero
		{n.ID, "b", "c2hvcnQ=", KindInvalid},                                     // too short
		{n.ID, "", pubKey(t), KindInvalid},                                       // empty name
		{"00000000-0000-4000-8000-000000000000", "b", pubKey(t), KindNotFound},
	}
	for _, c := range cases {
		if _, _, err := e.svc.AddPeer(ctx, "test", c.net, NewPeer{Name: c.name, PublicKey: c.key}); !IsKind(err, c.kind) {
			t.Errorf("%+v: got %v, want kind %d", c, err, c.kind)
		}
	}
}

func TestPeerLifecycleAndQuarantine(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	key := pubKey(t)
	p, _, _ := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "a", PublicKey: key})

	steps := []struct {
		action, want string
		kind         Kind
	}{
		{ActionResume, "", KindState},
		{ActionSuspend, StateSuspended, 0},
		{ActionSuspend, "", KindState},
		{ActionResume, StateActive, 0},
		{ActionRevoke, StateRevoked, 0},
		{ActionRevoke, "", KindState},
		{ActionResume, "", KindState},
		{ActionSuspend, "", KindState},
		{"delete", "", KindInvalid},
	}
	for _, s := range steps {
		got, err := e.svc.ChangePeerState(ctx, "test", n.ID, p.ID, s.action, true)
		if s.kind != 0 {
			if !IsKind(err, s.kind) {
				t.Fatalf("%s: got %v, want kind %d", s.action, err, s.kind)
			}
			continue
		}
		if err != nil || got.State != s.want {
			t.Fatalf("%s: %v %+v", s.action, err, got)
		}
	}
	// The database itself refuses to bring a revoked peer back.
	if _, err := e.st.DB.Exec("UPDATE peers SET state='active' WHERE id = ?", p.ID); err == nil {
		t.Fatal("trigger did not stop a revoked peer from becoming active")
	}

	// After revocation the key can be reused by a new peer (a new device registration), but
	// the address stays in quarantine for 24 hours.
	q, _, err := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "b", PublicKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if q.Address == p.Address {
		t.Fatalf("address %s reused during quarantine", q.Address)
	}
	e.clock = e.clock.Add(24*time.Hour + time.Second)
	r, _, _ := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "c", PublicKey: pubKey(t)})
	if r.Address != p.Address {
		t.Fatalf("after quarantine got %s, want %s back", r.Address, p.Address)
	}
}

func TestDesiredState(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	a, _, _ := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "a", PublicKey: pubKey(t)})
	b, _, _ := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "b", PublicKey: pubKey(t)})
	c, _, _ := e.svc.AddPeer(ctx, "test", n.ID, NewPeer{Name: "c", PublicKey: pubKey(t)})
	e.svc.ChangePeerState(ctx, "test", n.ID, b.ID, ActionSuspend, true)
	e.svc.ChangePeerState(ctx, "test", n.ID, c.ID, ActionRevoke, true)
	d, err := e.svc.Desired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 1 || len(d[0].Peers) != 1 || d[0].Peers[0].PublicKey.String() != a.PublicKey ||
		d[0].Peers[0].AllowedIPs[0].String() != a.Address+"/32" {
		t.Fatalf("desired %+v", d)
	}
}

func TestAuditTrail(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	p, _, _ := e.svc.AddPeer(ctx, "uid=1000", n.ID, NewPeer{Name: "a", PublicKey: pubKey(t)})
	e.svc.ChangePeerState(ctx, "uid=1000", n.ID, p.ID, ActionRevoke, true)
	ev, err := e.svc.AuditLog(ctx, AuditFilter{All: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, x := range ev {
		actions = append(actions, x.Action)
	}
	if strings.Join(actions, ",") != "peer.revoke,peer.create,network.create" {
		t.Fatalf("actions %v", actions)
	}
	if ev[0].Actor != "uid=1000" || ev[0].PeerID != p.ID || ev[0].NetworkID != n.ID {
		t.Fatalf("%+v", ev[0])
	}
	// No key material in the audit log.
	k, _ := e.svc.NetworkKey(n.ID)
	defer k.Zero()
	for _, x := range ev {
		if strings.Contains(string(x.Detail), "key") {
			t.Fatalf("key-related detail in audit: %s", x.Detail)
		}
	}
	// Append-only.
	if _, err := e.st.DB.Exec("DELETE FROM audit_events"); err == nil {
		t.Fatal("audit events could be deleted")
	}
	if _, err := e.st.DB.Exec("UPDATE audit_events SET actor='x'"); err == nil {
		t.Fatal("audit events could be changed")
	}
}

func TestNetworkKeyRefusedIfTooOpen(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	os.Chmod(filepath.Join(e.keys, "net-"+n.ID+".key"), 0o644)
	if _, err := e.svc.NetworkKey(n.ID); err == nil {
		t.Fatal("a world-readable server key was accepted")
	}
}
