// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package wgengine drives WireGuard interfaces. The reconciler tells it the desired state of
// each network (server key, port, address, peers) and it makes the running interface match.
// Implementations: userspace wireguard-go (Linux, stage T1); kernel and AmneziaWG later.
package wgengine

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/crypto/curve25519"

	"wtd/internal/secrets"
)

// ErrUnsupported is returned where no engine exists yet (macOS until stage T5).
var ErrUnsupported = errors.New("the WireGuard engine is not available on this system yet")

// PublicKey is a WireGuard public key.
type PublicKey [32]byte

// ParsePublicKey accepts the standard base64 form used by WireGuard tools.
func ParsePublicKey(s string) (PublicKey, error) {
	var k PublicKey
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return k, errors.New("a WireGuard public key is 32 bytes in standard base64 (44 characters)")
	}
	copy(k[:], b)
	if k == (PublicKey{}) {
		return k, errors.New("the all-zero public key is not valid")
	}
	return k, nil
}

func (k PublicKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// GeneratePrivateKey returns a new clamped Curve25519 private key.
func GeneratePrivateKey() (secrets.Secret, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return secrets.Secret{}, err
	}
	b[0] &= 248
	b[31] = (b[31] & 127) | 64
	return secrets.NewSecret(b), nil
}

// PublicFromPrivate derives the public key.
func PublicFromPrivate(priv secrets.Secret) (PublicKey, error) {
	var k PublicKey
	if priv.Len() != 32 {
		return k, errors.New("a WireGuard private key is 32 bytes")
	}
	pub, err := curve25519.X25519(priv.Bytes(), curve25519.Basepoint)
	if err != nil {
		return k, err
	}
	copy(k[:], pub)
	return k, nil
}

// Network is the desired state of one interface.
type Network struct {
	ID         string
	Interface  string
	PrivateKey secrets.Secret // owned by the caller; the engine copies what it needs
	ListenPort int
	Address    netip.Prefix // server address with the subnet length, e.g. 10.66.0.1/24
	MTU        int
}

// Peer is the desired state of one peer on an interface.
type Peer struct {
	PublicKey  PublicKey
	AllowedIPs []netip.Prefix
}

// PeerStats is what the running interface knows about a peer.
type PeerStats struct {
	PublicKey     PublicKey
	Endpoint      string
	LastHandshake time.Time // zero if never
	RxBytes       uint64
	TxBytes       uint64
}

// Engine is implemented by each backend. All methods are safe for concurrent use and
// idempotent: calling Apply twice with the same state changes nothing.
type Engine interface {
	// Apply creates the interface if needed and makes its key, port, address and peers match.
	// Peers not listed are removed at once, together with their session keys.
	Apply(n Network, peers []Peer) error
	// Remove tears the interface down. Removing an unknown network is not an error.
	Remove(networkID string) error
	// Stats reports the peers of a running network.
	Stats(networkID string) ([]PeerStats, error)
	// Close removes every interface created by this engine.
	Close() error
	// Name identifies the backend in logs and health, e.g. "userspace".
	Name() string
}

// DefaultMTU leaves room for the WireGuard overhead over a 1500-byte path.
const DefaultMTU = 1420

func validate(n Network) error {
	switch {
	case n.ID == "":
		return errors.New("network without id")
	case n.Interface == "" || len(n.Interface) > 15:
		return fmt.Errorf("interface name %q must be 1 to 15 characters", n.Interface)
	case n.PrivateKey.Len() != 32:
		return errors.New("network without a valid private key")
	case n.ListenPort < 1 || n.ListenPort > 65535:
		return fmt.Errorf("listen port %d out of range", n.ListenPort)
	case !n.Address.IsValid():
		return errors.New("network without an address")
	}
	return nil
}
