// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"strings"
	"testing"
)

func bp(b bool) *bool { return &b }

func TestNetworkAccessDefaults(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	if n.Access.Internet || n.Access.LAN || n.Access.PeerToPeer || n.Access.LANRouted || n.Access.LANPrefixes == nil {
		t.Fatalf("a new network must allow nothing: %+v", n.Access)
	}
	p, cfg, _ := e.svc.AddPeer(ctx, "t", n.ID, NewPeer{Name: "a", PublicKey: pubKey(t)})
	if p.Effective != (EffectiveAccess{}) || strings.Join(cfg.AllowedIPs, ",") != "10.66.0.0/24" {
		t.Fatalf("%+v %v", p.Effective, cfg.AllowedIPs)
	}
}

func TestAccessValidation(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	e.network(t, "office", "10.67.0.0/24", 51821)
	cases := []struct {
		in   NetworkAccess
		kind Kind
	}{
		{NetworkAccess{LAN: true}, KindInvalid},                                                 // no prefixes
		{NetworkAccess{LANPrefixes: []string{"192.168.1.1/24"}}, KindInvalid},                   // host bits
		{NetworkAccess{LANPrefixes: []string{"0.0.0.0/0"}}, KindInvalid},                        // that's internet
		{NetworkAccess{LANPrefixes: []string{"10.0.0.0/7"}}, KindInvalid},                       // too wide
		{NetworkAccess{LANPrefixes: []string{"10.66.0.0/16"}}, KindInvalid},                     // own subnet
		{NetworkAccess{LANPrefixes: []string{"10.67.0.0/24"}}, KindConflict},                    // another network
		{NetworkAccess{LANPrefixes: []string{"127.0.0.0/8"}}, KindInvalid},                      // loopback
		{NetworkAccess{LANPrefixes: []string{"224.0.0.0/4"}}, KindInvalid},                      // multicast
		{NetworkAccess{LANPrefixes: []string{"fd00::/64"}}, KindInvalid},                        // IPv6
		{NetworkAccess{LANPrefixes: []string{"192.168.0.0/16", "192.168.1.0/24"}}, KindInvalid}, // overlap
		{NetworkAccess{LANPrefixes: strings.Split(strings.Repeat("x,", MaxLANPrefixes+1), ",")[:MaxLANPrefixes+1]}, KindInvalid},
	}
	for _, c := range cases {
		if _, err := e.svc.UpdateNetworkAccess(ctx, "t", n.ID, c.in); !IsKind(err, c.kind) {
			t.Errorf("%+v: %v, want kind %d", c.in, err, c.kind)
		}
	}
	got, err := e.svc.UpdateNetworkAccess(ctx, "t", n.ID, NetworkAccess{LAN: true, LANPrefixes: []string{"192.168.2.0/24", "192.168.1.0/24"}, LANRouted: true})
	if err != nil || strings.Join(got.Access.LANPrefixes, ",") != "192.168.1.0/24,192.168.2.0/24" || !got.Access.LANRouted {
		t.Fatalf("%+v %v", got.Access, err)
	}
	// A new network cannot take a subnet that is now somebody's LAN.
	if _, err := e.svc.CreateNetwork(ctx, "t", NewNetwork{Name: "x", Subnet: "192.168.1.0/25", ListenPort: 51830, EndpointHost: "h"}); !IsKind(err, KindConflict) {
		t.Fatalf("subnet over a LAN prefix: %v", err)
	}
	// Access set at creation is validated the same way.
	if _, err := e.svc.CreateNetwork(ctx, "t", NewNetwork{Name: "y", Subnet: "10.68.0.0/24", ListenPort: 51831, EndpointHost: "h",
		Access: &NetworkAccess{LANPrefixes: []string{"10.66.0.0/24"}}}); !IsKind(err, KindConflict) {
		t.Fatalf("creation with a LAN over another network: %v", err)
	}
}

func TestEffectiveAccessAndClientConfig(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	e.svc.UpdateNetworkAccess(ctx, "t", n.ID, NetworkAccess{LAN: true, LANPrefixes: []string{"192.168.1.0/24"}})
	a, _, _ := e.svc.AddPeer(ctx, "t", n.ID, NewPeer{Name: "a", PublicKey: pubKey(t)})
	if !a.Effective.LAN || a.Effective.Internet {
		t.Fatalf("defaults not applied to a new peer: %+v", a.Effective)
	}
	cfg, _ := e.svc.PeerConfig(ctx, n.ID, a.ID)
	if strings.Join(cfg.AllowedIPs, ",") != "10.66.0.0/24,192.168.1.0/24" {
		t.Fatalf("LAN peer allowed IPs %v", cfg.AllowedIPs)
	}
	steps := []struct {
		o    PeerAccess
		want EffectiveAccess
		ips  string
	}{
		{PeerAccess{Internet: bp(true)}, EffectiveAccess{Internet: true, LAN: true}, "0.0.0.0/0,::/0"},
		{PeerAccess{LAN: bp(false)}, EffectiveAccess{}, "10.66.0.0/24"},
		{PeerAccess{PeerToPeer: bp(true)}, EffectiveAccess{LAN: true, PeerToPeer: true}, "10.66.0.0/24,192.168.1.0/24"},
		{PeerAccess{}, EffectiveAccess{LAN: true}, "10.66.0.0/24,192.168.1.0/24"}, // all null: back to the network
	}
	for _, s := range steps {
		p, err := e.svc.UpdatePeerAccess(ctx, "t", n.ID, a.ID, s.o)
		if err != nil || p.Effective != s.want {
			t.Fatalf("%+v: %+v %v", s.o, p.Effective, err)
		}
		cfg, _ := e.svc.PeerConfig(ctx, n.ID, a.ID)
		if strings.Join(cfg.AllowedIPs, ",") != s.ips {
			t.Fatalf("%+v: allowed IPs %v", s.o, cfg.AllowedIPs)
		}
	}
	// The network default changes every peer that follows it.
	e.svc.UpdateNetworkAccess(ctx, "t", n.ID, NetworkAccess{Internet: true})
	if p, _ := e.svc.GetPeer(ctx, a.ID); !p.Effective.Internet || p.Effective.LAN {
		t.Fatalf("after network change: %+v", p.Effective)
	}
	// LAN override without prefixes on the network has no effect.
	p, _ := e.svc.UpdatePeerAccess(ctx, "t", n.ID, a.ID, PeerAccess{LAN: bp(true)})
	if p.Effective.LAN {
		t.Fatal("LAN access without any LAN prefix")
	}
	// Desired state carries what the firewall needs.
	d, _ := e.svc.Desired(ctx)
	if len(d) != 1 || len(d[0].Access) != 1 || d[0].Access[0].Address.String() != a.Address || !d[0].Access[0].Effective.Internet {
		t.Fatalf("desired %+v", d)
	}
	// Revoked peers have no config and no overrides to change.
	e.svc.ChangePeerState(ctx, "t", n.ID, a.ID, ActionRevoke, true)
	if _, err := e.svc.PeerConfig(ctx, n.ID, a.ID); !IsKind(err, KindState) {
		t.Fatalf("config of a revoked peer: %v", err)
	}
	if _, err := e.svc.UpdatePeerAccess(ctx, "t", n.ID, a.ID, PeerAccess{}); !IsKind(err, KindState) {
		t.Fatalf("override on a revoked peer: %v", err)
	}
	if d, _ := e.svc.Desired(ctx); len(d[0].Access) != 0 {
		t.Fatal("revoked peer in the firewall policy")
	}
	// Other networks cannot change this network's peers.
	m := e.network(t, "office", "10.67.0.0/24", 51821)
	b, _, _ := e.svc.AddPeer(ctx, "t", n.ID, NewPeer{Name: "b", PublicKey: pubKey(t)})
	if _, err := e.svc.UpdatePeerAccess(ctx, "t", m.ID, b.ID, PeerAccess{Internet: bp(true)}); !IsKind(err, KindNotFound) {
		t.Fatalf("override across networks: %v", err)
	}
	// Both changes are audited.
	ev, _ := e.svc.AuditLog(ctx, AuditFilter{All: true})
	var acc, peer int
	for _, x := range ev {
		switch x.Action {
		case "network.access":
			acc++
		case "peer.access":
			peer++
		}
	}
	if acc != 2 || peer != 5 {
		t.Fatalf("audit: %d network.access, %d peer.access", acc, peer)
	}
}
