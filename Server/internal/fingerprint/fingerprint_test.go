// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package fingerprint

import (
	"encoding/base64"
	"testing"
)

// Reference vectors, computed with an independent implementation (Python, hashlib). The
// WireTunnels app must produce the same strings.
var vectors = []struct{ key, fp string }{
	{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "SN5Q-PKDA-E96H"},
	{"hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=", "SDPA-8WBE-9PG3"}, // RFC 7748 6.1, Alice
	{"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "DQAE-Q12E-HWWS"}, // bytes 0..31
}

func key(t *testing.T, s string) [32]byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatal(s)
	}
	return [32]byte(b)
}

func TestVectors(t *testing.T) {
	for _, v := range vectors {
		if got := Of(key(t, v.key)); got != v.fp {
			t.Errorf("%s: %s, want %s", v.key, got, v.fp)
		}
	}
}

func TestMatches(t *testing.T) {
	k := key(t, vectors[1].key) // SDPA-8WBE-9PG3
	for _, typed := range []string{"SDPA-8WBE-9PG3", "sdpa8wbe9pg3", " sdpa 8wbe 9pg3 ", "SDPA-8WBE-9PG3"} {
		if ok, err := Matches(k, typed); !ok || err != nil {
			t.Errorf("%q: %v %v", typed, ok, err)
		}
	}
	// Read-aloud confusions are forgiven: O for 0, I and L for 1.
	z := key(t, vectors[2].key) // DQAE-Q12E-HWWS
	for _, typed := range []string{"DQAE-QI2E-HWWS", "dqae-ql2e-hwws"} {
		if ok, _ := Matches(z, typed); !ok {
			t.Errorf("%q not accepted", typed)
		}
	}
	// Wrong symbols do not match; malformed input is an error.
	if ok, err := Matches(k, "SDPA-8WBE-9PG4"); ok || err != nil {
		t.Errorf("one symbol off: %v %v", ok, err)
	}
	for _, bad := range []string{"", "SDPA-8WBE-9PG", "SDPA-8WBE-9PG33", "SDPA-8WBE-9PGU", "SDPÀ-8WBE-9PG3", "SDPA_8WBE_9PG3"} {
		if ok, err := Matches(k, bad); ok || err == nil {
			t.Errorf("%q: %v %v", bad, ok, err)
		}
	}
}

func TestAlphabet(t *testing.T) {
	seen := map[rune]bool{}
	for _, r := range alphabet {
		if seen[r] || r == 'I' || r == 'L' || r == 'O' || r == 'U' {
			t.Fatalf("bad alphabet symbol %c", r)
		}
		seen[r] = true
	}
	if len(seen) != 32 {
		t.Fatal(len(seen))
	}
}
