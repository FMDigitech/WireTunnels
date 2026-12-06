// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package reconcile

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"wtd/internal/domain"
	"wtd/internal/netcfg"
	"wtd/internal/secrets"
	"wtd/internal/store"
	"wtd/internal/wgengine"
)

var ctx = context.Background()

func setup(t *testing.T) (*domain.Service, *wgengine.Fake, *Reconciler) {
	t.Helper()
	syscall.Umask(0o077)
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "keys"), 0o700)
	b := make([]byte, 32)
	rand.Read(b)
	st, err := store.Create(ctx, filepath.Join(dir, "wtd.db"), secrets.NewSecret(b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc := domain.NewService(st, filepath.Join(dir, "keys"))
	f := wgengine.NewFake()
	return svc, f, New(svc, f, &netcfg.Fake{}, 8640, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func key(t *testing.T) string {
	k, _ := wgengine.GeneratePrivateKey()
	p, _ := wgengine.PublicFromPrivate(k)
	return p.String()
}

func TestApplyAndRevoke(t *testing.T) {
	svc, f, r := setup(t)
	n, _ := svc.CreateNetwork(ctx, "t", domain.NewNetwork{Name: "home", Subnet: "10.66.0.0/24", ListenPort: 51820, EndpointHost: "h"})
	a, _, _ := svc.AddPeer(ctx, "t", n.ID, domain.NewPeer{Name: "a", PublicKey: key(t)})
	b, _, _ := svc.AddPeer(ctx, "t", n.ID, domain.NewPeer{Name: "b", PublicKey: key(t)})
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	fn, ok := f.Network(n.ID)
	if !ok || len(fn.Peers) != 2 || fn.Interface != "wtd0" || fn.ListenPort != 51820 || fn.Address != "10.66.0.1/24" {
		t.Fatalf("%+v", fn)
	}
	if fn.PublicKey.String() != n.ServerPublicKey {
		t.Fatal("engine got a different server key")
	}
	ka, _ := wgengine.ParsePublicKey(a.PublicKey)
	if ips := fn.Peers[ka]; len(ips) != 1 || ips[0] != a.Address+"/32" {
		t.Fatalf("allowed IPs %v", ips)
	}
	// Revoke and suspend: both disappear from the engine on the next pass.
	svc.ChangePeerState(ctx, "t", n.ID, a.ID, domain.ActionRevoke, true)
	svc.ChangePeerState(ctx, "t", n.ID, b.ID, domain.ActionSuspend, true)
	r.Sync(ctx)
	if fn, _ := f.Network(n.ID); len(fn.Peers) != 0 {
		t.Fatalf("peers still on the interface: %v", fn.Peers)
	}
	svc.ChangePeerState(ctx, "t", n.ID, b.ID, domain.ActionResume, true)
	r.Sync(ctx)
	if fn, _ := f.Network(n.ID); len(fn.Peers) != 1 {
		t.Fatalf("resumed peer missing: %v", fn.Peers)
	}
}

func TestFailureAndRecovery(t *testing.T) {
	svc, f, r := setup(t)
	n, _ := svc.CreateNetwork(ctx, "t", domain.NewNetwork{Name: "home", Subnet: "10.66.0.0/24", ListenPort: 51820, EndpointHost: "h"})
	f.SetFail(errors.New("boom"))
	if err := r.Sync(ctx); err == nil || r.OK() || r.LastError() == "" {
		t.Fatal("failure not reported")
	}
	// The background loop retries every second after a failure.
	c, cancel := context.WithCancel(ctx)
	defer cancel()
	go r.Run(c, time.Hour)
	time.Sleep(200 * time.Millisecond)
	f.SetFail(nil)
	deadline := time.Now().Add(3 * time.Second)
	for !r.OK() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !r.OK() {
		t.Fatal("did not recover after the engine came back")
	}
	if _, ok := f.Network(n.ID); !ok {
		t.Fatal("network not applied after recovery")
	}
}

func TestNoEngine(t *testing.T) {
	svc, _, _ := setup(t)
	r := New(svc, nil, nil, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := r.Sync(ctx); err != nil || !r.OK() {
		t.Fatalf("without networks there is nothing to do: %v", err)
	}
	svc.CreateNetwork(ctx, "t", domain.NewNetwork{Name: "home", Subnet: "10.66.0.0/24", ListenPort: 51820, EndpointHost: "h"})
	if err := r.Sync(ctx); !errors.Is(err, wgengine.ErrUnsupported) || r.OK() {
		t.Fatalf("got %v", err)
	}
}

func TestTriggerRunsPass(t *testing.T) {
	svc, f, r := setup(t)
	c, cancel := context.WithCancel(ctx)
	defer cancel()
	go r.Run(c, time.Hour)
	time.Sleep(100 * time.Millisecond)
	n, _ := svc.CreateNetwork(ctx, "t", domain.NewNetwork{Name: "home", Subnet: "10.66.0.0/24", ListenPort: 51820, EndpointHost: "h"})
	r.Trigger()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := f.Network(n.ID); ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("Trigger did not cause a pass")
}

func TestFirewallPolicy(t *testing.T) {
	svc, f, _ := setup(t)
	fw := &netcfg.Fake{}
	r := New(svc, f, fw, 8640, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tr := true
	n, _ := svc.CreateNetwork(ctx, "t", domain.NewNetwork{Name: "home", Subnet: "10.66.0.0/24", ListenPort: 51820, EndpointHost: "h",
		Access: &domain.NetworkAccess{LAN: true, LANPrefixes: []string{"192.168.1.0/24"}}})
	a, _, _ := svc.AddPeer(ctx, "t", n.ID, domain.NewPeer{Name: "a", PublicKey: key(t)})
	b, _, _ := svc.AddPeer(ctx, "t", n.ID, domain.NewPeer{Name: "b", PublicKey: key(t)})
	svc.UpdatePeerAccess(ctx, "t", n.ID, b.ID, domain.PeerAccess{Internet: &tr})
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(fw.Last) != 1 {
		t.Fatalf("policies %+v", fw.Last)
	}
	p := fw.Last[0]
	if p.Interface != "wtd0" || p.APIPort != 8640 || !p.LANNAT || len(p.LAN) != 1 || len(p.LANPeers) != 2 ||
		len(p.Internet) != 1 || p.Internet[0].String() != b.Address || len(p.PeerToPeer) != 0 {
		t.Fatalf("policy %+v", p)
	}
	// Revoking a peer removes it from the rules in the same pass that removes it from the engine.
	svc.ChangePeerState(ctx, "t", n.ID, b.ID, domain.ActionRevoke, true)
	r.Sync(ctx)
	if len(fw.Last[0].Internet) != 0 || len(fw.Last[0].LANPeers) != 1 || fw.Last[0].LANPeers[0].String() != a.Address {
		t.Fatalf("after revoke %+v", fw.Last[0])
	}
}

// Without a working firewall no interface comes up (fail closed).
func TestNoFirewallNoNetworks(t *testing.T) {
	svc, f, _ := setup(t)
	svc.CreateNetwork(ctx, "t", domain.NewNetwork{Name: "home", Subnet: "10.66.0.0/24", ListenPort: 51820, EndpointHost: "h"})
	r := New(svc, f, nil, 8640, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := r.Sync(ctx); err == nil || r.OK() {
		t.Fatal("no error without a firewall")
	}
	if f.Count() != 0 {
		t.Fatal("interface up without a firewall")
	}
	fw := &netcfg.Fake{Fail: errors.New("nft broken")}
	r = New(svc, f, fw, 8640, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := r.Sync(ctx); err == nil || f.Count() != 0 {
		t.Fatal("interface up although the rules failed")
	}
}

// Without knowing the desired state, a pass says nothing about which networks are up: whoever
// listens on them (the network API) must keep what it has.
func TestUnreadableStoreKeepsWhatIsUp(t *testing.T) {
	svc, _, r := setup(t)
	svc.CreateNetwork(ctx, "t", domain.NewNetwork{Name: "home", Subnet: "10.66.0.0/24", ListenPort: 51820, EndpointHost: "h"})
	var passes []int
	r.OnPass(func(up []domain.Network) { passes = append(passes, len(up)) })
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := r.Sync(gone); err == nil {
		t.Fatal("a pass with a cancelled context succeeded")
	}
	if len(passes) != 1 || passes[0] != 1 {
		t.Fatalf("passes reported: %v, want one with the network up", passes)
	}
}
