// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package netcfg

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

func a(s string) netip.Addr   { return netip.MustParseAddr(s) }
func p(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func sample() []Network {
	return []Network{
		{Interface: "wtd1", Subnet: p("10.67.0.0/24"), Server: a("10.67.0.1"), APIPort: 8640,
			Internet: []netip.Addr{a("10.67.0.2")}},
		{Interface: "wtd0", Subnet: p("10.66.0.0/24"), Server: a("10.66.0.1"), APIPort: 8640,
			LAN: []netip.Prefix{p("192.168.1.0/24")}, LANNAT: true,
			Internet: []netip.Addr{a("10.66.0.4")}, LANPeers: []netip.Addr{a("10.66.0.3"), a("10.66.0.4")},
			PeerToPeer: []netip.Addr{a("10.66.0.5"), a("10.66.0.6")}},
	}
}

func TestRulesetShape(t *testing.T) {
	rs, err := Ruleset(sample())
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("WTD_RULESET_OUT") != "" { // for checking with "nft -c -f" on Linux
		os.WriteFile(os.Getenv("WTD_RULESET_OUT"), []byte(rs), 0o644)
	}
	must := []string{
		"table inet wtd\ndelete table inet wtd\ntable inet wtd {",
		// Sets hold exactly the allowed peers.
		"set wtd0_lan {\n\t\ttype ipv4_addr\n\t\telements = { 10.66.0.3, 10.66.0.4 }",
		"set wtd0_internet {\n\t\ttype ipv4_addr\n\t\telements = { 10.66.0.4 }",
		"set wtd0_lan_prefixes {\n\t\ttype ipv4_addr; flags interval\n\t\telements = { 192.168.1.0/24 }",
		"set wtd1_lan {\n\t\ttype ipv4_addr\n\t}", // empty: no elements clause
		// The server answers ping and the API only.
		`iifname "wtd0" ip daddr 10.66.0.1 tcp dport 8640 accept`,
		`iifname "wtd0" ip saddr != 10.66.0.0/24 drop`,
		// Forwarding: per network, default drop, never towards another wtd interface except
		// peer to peer on the same one.
		`iifname "wtd0" jump forward_wtd0`,
		`oifname "wtd0" ip saddr @wtd0_p2p ip daddr @wtd0_p2p accept`,
		`oifname != "wtd*" ip saddr @wtd0_internet ip daddr != @private accept`,
		`oifname "wtd*" drop`,
		// NAT towards the LAN (lan_nat) and Internet.
		`oifname != "wtd*" ip saddr 10.66.0.0/24 ip daddr @wtd0_lan_prefixes masquerade`,
		`oifname != "wtd*" ip saddr @wtd1_internet ip daddr != @private masquerade`,
	}
	for _, m := range must {
		if !strings.Contains(rs, m) {
			t.Errorf("missing:\n%s\n--- in ---\n%s", m, rs)
		}
	}
	// Every per-network chain ends with drop, and so do the dispatch chains.
	for _, c := range []string{"chain forward_wtd0 {", "chain forward_wtd1 {", "chain from_peers {", "chain peers_to_server {"} {
		i := strings.Index(rs, c)
		j := strings.Index(rs[i:], "}")
		if !strings.HasSuffix(strings.TrimSpace(rs[i:i+j]), "drop") {
			t.Errorf("%s does not end with drop", c)
		}
	}
	// Networks come out sorted, so the same policy gives the same text.
	if strings.Index(rs, "forward_wtd0 {") > strings.Index(rs, "forward_wtd1 {") {
		t.Error("not sorted")
	}
	rs2, _ := Ruleset([]Network{sample()[1], sample()[0]})
	if rs != rs2 {
		t.Error("order changes the rules")
	}
}

func TestRulesetWithoutLANNAT(t *testing.T) {
	n := sample()[1]
	n.LANNAT = false
	rs, _ := Ruleset([]Network{n})
	if strings.Contains(rs, "@wtd0_lan_prefixes masquerade") {
		t.Fatal("masquerade towards the LAN in routed mode")
	}
}

func TestRulesetEmpty(t *testing.T) {
	rs, err := Ruleset(nil)
	if err != nil || rs != "table inet wtd\ndelete table inet wtd\n" {
		t.Fatalf("%q %v", rs, err)
	}
}

// Nothing but validated values reaches the nft text.
func TestValidateRefusesInjection(t *testing.T) {
	base := sample()[1]
	bad := []func(*Network){
		func(n *Network) { n.Interface = `wtd0" accept; #` },
		func(n *Network) { n.Interface = "eth0" },
		func(n *Network) { n.Interface = "wtd0\nflush ruleset" },
		func(n *Network) { n.Subnet = netip.Prefix{} },
		func(n *Network) { n.Subnet = p("10.66.0.1/24") }, // not masked
		func(n *Network) { n.Server = a("10.99.0.1") },
		func(n *Network) { n.LAN = []netip.Prefix{p("0.0.0.0/0")} },
		func(n *Network) { n.LAN = []netip.Prefix{p("fd00::/64")} },
		func(n *Network) { n.Internet = []netip.Addr{a("8.8.8.8")} },
		func(n *Network) { n.PeerToPeer = []netip.Addr{n.Server} },
		func(n *Network) { n.APIPort = 70000 },
	}
	for i, f := range bad {
		n := base
		f(&n)
		if _, err := Ruleset([]Network{n}); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestNeedsForwarding(t *testing.T) {
	n := Network{}
	if n.NeedsForwarding() {
		t.Fatal("empty needs forwarding")
	}
	n.PeerToPeer = []netip.Addr{a("10.66.0.2")}
	if n.NeedsForwarding() {
		t.Fatal("one p2p peer alone needs forwarding")
	}
	n.LANPeers = []netip.Addr{a("10.66.0.2")}
	if n.NeedsForwarding() {
		t.Fatal("LAN peers without prefixes need forwarding")
	}
	n.LAN = []netip.Prefix{p("192.168.1.0/24")}
	if !n.NeedsForwarding() {
		t.Fatal("LAN access without forwarding")
	}
}

func TestPrivateIsDisjoint(t *testing.T) {
	var ps []netip.Prefix
	for _, s := range Private {
		q := p(s)
		for _, o := range ps {
			if o.Overlaps(q) {
				t.Fatalf("%s overlaps %s", o, q)
			}
		}
		ps = append(ps, q)
	}
}
