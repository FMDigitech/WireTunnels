// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fingerprint computes the short, readable fingerprint of a WireGuard public key that
// the requester reads aloud and the administrator types to confirm an access request
// (PROGETTO-WTD.md 6.4, question K, threat M25).
//
// Version 1, decided on 2026-11-29:
//
//	h  = SHA-256("wiretunnels-fingerprint-v1" || 0x00 || public key, 32 raw bytes)
//	fp = the first 60 bits of h, most significant first, as 12 symbols of Crockford base32
//	     (0123456789ABCDEFGHJKMNPQRSTVWXYZ), shown in three groups of four: 7KQ2-M9XD-3HNP
//
// 60 bits: replacing the key in transit with one that has the same fingerprint takes about
// 2^60 key generations, years even with many GPUs. Crockford base32 has no I, L, O or U, so
// nothing is confused when read aloud. When parsing typed input, case, spaces and hyphens are
// ignored and O is read as 0, I and L as 1. The WireTunnels app implements the same function;
// the test vectors in fingerprint_test.go are the reference for both.
package fingerprint

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
)

const (
	alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	domain   = "wiretunnels-fingerprint-v1"
	// Symbols is the length without separators.
	Symbols = 12
)

// Of returns the fingerprint of a 32-byte public key, formatted as XXXX-XXXX-XXXX.
func Of(publicKey [32]byte) string {
	raw := raw(publicKey)
	return raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12]
}

func raw(publicKey [32]byte) string {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(publicKey[:])
	sum := h.Sum(nil)
	// 60 bits = the first 7.5 bytes; read them as a big-endian 64-bit number and take the top 60.
	var v uint64
	for _, b := range sum[:8] {
		v = v<<8 | uint64(b)
	}
	v >>= 4
	out := make([]byte, Symbols)
	for i := Symbols - 1; i >= 0; i-- {
		out[i] = alphabet[v&31]
		v >>= 5
	}
	return string(out)
}

// ErrFormat means the typed text is not 12 Crockford base32 symbols.
var ErrFormat = errors.New("a fingerprint is 12 letters and digits, such as 7KQ2-M9XD-3HNP")

// Normalize turns typed input into the 12 canonical symbols.
func Normalize(typed string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToUpper(typed) {
		switch {
		case r == '-' || r == ' ' || r == '\t':
			continue
		case r == 'O':
			r = '0'
		case r == 'I' || r == 'L':
			r = '1'
		}
		if r > 127 || !strings.ContainsRune(alphabet, r) {
			return "", ErrFormat
		}
		b.WriteRune(r)
	}
	if b.Len() != Symbols {
		return "", ErrFormat
	}
	return b.String(), nil
}

// Matches reports whether typed is the fingerprint of publicKey. Malformed input does not
// match; the comparison is in constant time.
func Matches(publicKey [32]byte, typed string) (bool, error) {
	n, err := Normalize(typed)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(n), []byte(raw(publicKey))) == 1, nil
}
