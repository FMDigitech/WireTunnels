// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package secrets holds secret material (such as the store encryption key) in a type that
// never prints its content, and loads it from protected files.
package secrets

import (
	"fmt"
	"log/slog"
	"runtime"
)

const redacted = "[redacted]"

// Secret is a byte slice that refuses to be printed, logged or serialised.
// The zero value is an empty secret.
type Secret struct {
	b []byte
}

// NewSecret takes ownership of b. The caller must not keep or reuse b.
func NewSecret(b []byte) Secret { return Secret{b: b} }

// Bytes returns the secret material. Callers must not keep the slice beyond the Secret's life
// and must not print it.
func (s Secret) Bytes() []byte { return s.b }

// Len is the length of the secret in bytes.
func (s Secret) Len() int { return len(s.b) }

// Clone returns an independent copy, to be zeroed separately.
func (s Secret) Clone() Secret {
	c := make([]byte, len(s.b))
	copy(c, s.b)
	return Secret{b: c}
}

// Zero overwrites the secret in memory. Known limit: the Go runtime may already have copied
// the content elsewhere (garbage collector, stack growth); this is a mitigation, not a guarantee.
func (s Secret) Zero() { Zero(s.b) }

// Zero overwrites b with zeros.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// String, GoString, Format, LogValue, MarshalText and MarshalJSON all hide the content.

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// Format covers every fmt verb, including %x and %v with flags.
func (Secret) Format(f fmt.State, _ rune) { fmt.Fprint(f, redacted) }
