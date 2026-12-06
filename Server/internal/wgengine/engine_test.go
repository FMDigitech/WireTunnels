// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package wgengine

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wtd/internal/secrets"
)

// Test vector from RFC 7748 section 6.1 (Alice).
func TestPublicFromPrivate(t *testing.T) {
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	want := "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
	pub, err := PublicFromPrivate(secrets.NewSecret(priv))
	if err != nil || hex.EncodeToString(pub[:]) != want {
		t.Fatalf("got %x, %v", pub, err)
	}
}

func TestGeneratedKeysAreClamped(t *testing.T) {
	for i := 0; i < 50; i++ {
		k, err := GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		b := k.Bytes()
		if b[0]&7 != 0 || b[31]&128 != 0 || b[31]&64 == 0 {
			t.Fatalf("not clamped: %x", b)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	k, _ := GeneratePrivateKey()
	p, _ := PublicFromPrivate(k)
	q, err := ParsePublicKey(p.String())
	if err != nil || q != p {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"", "x", base64.StdEncoding.EncodeToString(make([]byte, 31)),
		base64.StdEncoding.EncodeToString(make([]byte, 32)), base64.RawURLEncoding.EncodeToString(p[:])} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The UAPI reader parses peers and never keeps the private key line, even split across writes.
func TestUAPIReader(t *testing.T) {
	privHex := strings.Repeat("ab", 32)
	k1, k2 := strings.Repeat("01", 32), strings.Repeat("02", 32)
	text := "private_key=" + privHex + "\nlisten_port=51820\n" +
		"public_key=" + k1 + "\npreshared_key=" + strings.Repeat("00", 32) + "\nprotocol_version=1\nendpoint=192.0.2.1:4000\n" +
		"last_handshake_time_sec=1764417600\nlast_handshake_time_nsec=5\ntx_bytes=10\nrx_bytes=20\npersistent_keepalive_interval=0\nallowed_ip=10.66.0.2/32\n" +
		"public_key=" + k2 + "\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\ntx_bytes=0\nrx_bytes=0\n"
	for _, chunk := range []int{len(text), 1, 7, 13} {
		r := &uapiReader{}
		for i := 0; i < len(text); i += chunk {
			end := i + chunk
			if end > len(text) {
				end = len(text)
			}
			r.Write([]byte(text[i:end]))
		}
		r.flush()
		if len(r.peers) != 2 {
			t.Fatalf("chunk %d: %d peers", chunk, len(r.peers))
		}
		p := r.peers[0]
		if hex.EncodeToString(p.PublicKey[:]) != k1 || p.Endpoint != "192.0.2.1:4000" || p.RxBytes != 20 || p.TxBytes != 10 ||
			!p.LastHandshake.Equal(time.Unix(1764417600, 5)) {
			t.Fatalf("chunk %d: %+v", chunk, p)
		}
		if !r.peers[1].LastHandshake.IsZero() {
			t.Fatalf("peer without handshake got %v", r.peers[1].LastHandshake)
		}
		if strings.Contains(string(r.pending), "ab") {
			t.Fatalf("chunk %d: private key bytes kept in the reader", chunk)
		}
	}
}

func TestFakeNeverKeepsPrivateKey(t *testing.T) {
	f := NewFake()
	k, _ := GeneratePrivateKey()
	n := Network{ID: "n", Interface: "wtd0", PrivateKey: k, ListenPort: 1, Address: mustPrefix("10.66.0.1/24")}
	if err := f.Apply(n, nil); err != nil {
		t.Fatal(err)
	}
	k.Zero() // the caller owns the key and zeroes it; the fake must still work
	if fn, _ := f.Network("n"); fn.PublicKey == (PublicKey{}) {
		t.Fatal("public key not recorded")
	}
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }
