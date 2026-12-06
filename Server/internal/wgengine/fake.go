// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package wgengine

import (
	"errors"
	"sort"
	"sync"
)

// Fake is an in-memory engine for tests: it records the desired state it is given.
type Fake struct {
	mu       sync.Mutex
	networks map[string]FakeNetwork
	// Fail, when set, makes Apply and Remove return it (to test retries and health).
	Fail  error
	Calls int
}

// FakeNetwork is what Fake holds for one network. It never keeps the private key.
type FakeNetwork struct {
	Interface  string
	ListenPort int
	Address    string
	PublicKey  PublicKey
	Peers      map[PublicKey][]string
}

func NewFake() *Fake { return &Fake{networks: map[string]FakeNetwork{}} }

func (f *Fake) Name() string { return "fake" }

func (f *Fake) Apply(n Network, peers []Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls++
	if f.Fail != nil {
		return f.Fail
	}
	if err := validate(n); err != nil {
		return err
	}
	pub, err := PublicFromPrivate(n.PrivateKey)
	if err != nil {
		return err
	}
	fn := FakeNetwork{Interface: n.Interface, ListenPort: n.ListenPort, Address: n.Address.String(), PublicKey: pub, Peers: map[PublicKey][]string{}}
	for _, p := range peers {
		if _, dup := fn.Peers[p.PublicKey]; dup {
			return errors.New("duplicate peer key")
		}
		var ips []string
		for _, a := range p.AllowedIPs {
			ips = append(ips, a.String())
		}
		sort.Strings(ips)
		fn.Peers[p.PublicKey] = ips
	}
	f.networks[n.ID] = fn
	return nil
}

func (f *Fake) Remove(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls++
	if f.Fail != nil {
		return f.Fail
	}
	delete(f.networks, id)
	return nil
}

func (f *Fake) Stats(id string) ([]PeerStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.networks[id]
	if !ok {
		return nil, errors.New("network not running")
	}
	var out []PeerStats
	for k := range n.Peers {
		out = append(out, PeerStats{PublicKey: k})
	}
	return out, nil
}

func (f *Fake) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networks = map[string]FakeNetwork{}
	return nil
}

// Network returns a copy of the state applied for a network.
func (f *Fake) Network(id string) (FakeNetwork, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.networks[id]
	return n, ok
}

// SetFail changes the failure injected in Apply and Remove.
func (f *Fake) SetFail(err error) {
	f.mu.Lock()
	f.Fail = err
	f.mu.Unlock()
}

// Count returns how many networks are applied.
func (f *Fake) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.networks)
}
