// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

// Package reconcile makes the running interfaces match the store, which is the source of
// truth. It runs after every change and at a fixed interval, so a crash, a restart or a manual
// change to an interface is corrected on its own, and a revocation has a single point where
// it takes effect. See PROGETTO-WTD.md, section 3.
package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"wtd/internal/domain"
	"wtd/internal/netcfg"
	"wtd/internal/wgengine"
)

// Reconciler applies the desired state to an engine.
type Reconciler struct {
	svc     *domain.Service
	eng     wgengine.Engine
	fw      netcfg.Firewall
	apiPort int
	log     *slog.Logger
	mu      sync.Mutex // one pass at a time
	applied map[string]bool
	trigger chan struct{}
	ok      atomic.Bool
	lastErr atomic.Value // string
	onPass  func([]domain.Network)
}

// OnPass registers a function called after every pass with the networks whose interface is up
// (the network API listens on their server addresses). Set it before Run.
func (r *Reconciler) OnPass(f func(up []domain.Network)) { r.onPass = f }

// New returns a reconciler. eng may be nil when no engine exists on this system: networks
// then stay unapplied and health reports it. fw may be nil only together with eng: without a
// firewall no network starts (fail closed, M12). apiPort is the network API port the firewall
// lets peers reach on the server address (0: none).
func New(svc *domain.Service, eng wgengine.Engine, fw netcfg.Firewall, apiPort int, log *slog.Logger) *Reconciler {
	r := &Reconciler{svc: svc, eng: eng, fw: fw, apiPort: apiPort, log: log, applied: map[string]bool{}, trigger: make(chan struct{}, 1)}
	r.ok.Store(true)
	r.lastErr.Store("")
	return r
}

// OK is false while the last pass failed.
func (r *Reconciler) OK() bool { return r.ok.Load() }

// LastError is the message of the last failure, empty when OK.
func (r *Reconciler) LastError() string { return r.lastErr.Load().(string) }

// Trigger asks for a pass soon, without waiting.
func (r *Reconciler) Trigger() {
	select {
	case r.trigger <- struct{}{}:
	default:
	}
}

// Sync runs one pass now and returns when it is done.
func (r *Reconciler) Sync(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	up, known, err := r.pass(ctx)
	// Without the desired state nothing is known about the networks: what is up stays as it is.
	if r.onPass != nil && known {
		r.onPass(up)
	}
	if err != nil {
		if r.ok.Swap(false) || r.LastError() != err.Error() {
			r.log.Error("reconciliation failed; retrying", "error", err)
		}
		r.lastErr.Store(err.Error())
		return err
	}
	if !r.ok.Swap(true) {
		r.log.Info("reconciliation working again")
	}
	r.lastErr.Store("")
	return nil
}

// pass applies the desired state and returns the networks that are up; known is false if the
// desired state could not be read.
func (r *Reconciler) pass(ctx context.Context) (up []domain.Network, known bool, err error) {
	desired, err := r.svc.Desired(ctx)
	if err != nil {
		return nil, false, err
	}
	if r.eng == nil {
		if len(desired) > 0 {
			return nil, true, wgengine.ErrUnsupported
		}
		return nil, true, nil
	}
	if r.fw == nil {
		if len(desired) > 0 {
			return nil, true, errors.New("no firewall available (nftables): networks stay down until it works")
		}
		return nil, true, nil
	}
	// The firewall first: a revoked peer or a reduced permission is out of the rules before
	// anything else changes; a new peer is denied until its rules exist.
	policies, err := policies(desired, r.apiPort)
	if err != nil {
		return nil, false, err
	}
	if err := r.fw.Apply(policies); err != nil {
		return nil, true, err
	}
	var errs []error
	seen := map[string]bool{}
	for _, d := range desired {
		seen[d.Network.ID] = true
		if err := r.apply(d); err != nil {
			errs = append(errs, err)
			continue
		}
		r.applied[d.Network.ID] = true
		up = append(up, d.Network)
	}
	for id := range r.applied {
		if !seen[id] {
			if err := r.eng.Remove(id); err != nil {
				errs = append(errs, err)
				continue
			}
			delete(r.applied, id)
		}
	}
	return up, true, errors.Join(errs...)
}

func (r *Reconciler) apply(d domain.DesiredNetwork) error {
	key, err := r.svc.NetworkKey(d.Network.ID)
	if err != nil {
		return err
	}
	defer key.Zero()
	subnet, err := netip.ParsePrefix(d.Network.Subnet)
	if err != nil {
		return err
	}
	server, err := netip.ParseAddr(d.Network.ServerAddress)
	if err != nil {
		return err
	}
	return r.eng.Apply(wgengine.Network{
		ID: d.Network.ID, Interface: d.Network.Interface, PrivateKey: key,
		ListenPort: d.Network.ListenPort, Address: netip.PrefixFrom(server, subnet.Bits()),
	}, d.Peers)
}

func policies(desired []domain.DesiredNetwork, apiPort int) ([]netcfg.Network, error) {
	var out []netcfg.Network
	for _, d := range desired {
		n := d.Network
		subnet, err := netip.ParsePrefix(n.Subnet)
		if err != nil {
			return nil, err
		}
		server, err := netip.ParseAddr(n.ServerAddress)
		if err != nil {
			return nil, err
		}
		p := netcfg.Network{Interface: n.Interface, Subnet: subnet, Server: server, APIPort: apiPort, LANNAT: !n.Access.LANRouted}
		for _, s := range n.Access.LANPrefixes {
			lp, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			p.LAN = append(p.LAN, lp)
		}
		for _, a := range d.Access {
			if a.Effective.Internet {
				p.Internet = append(p.Internet, a.Address)
			}
			if a.Effective.LAN {
				p.LANPeers = append(p.LANPeers, a.Address)
			}
			if a.Effective.PeerToPeer {
				p.PeerToPeer = append(p.PeerToPeer, a.Address)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// Run reconciles on every Trigger and every interval until ctx ends. After a failure it
// retries every second until it succeeds.
func (r *Reconciler) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.trigger:
		case <-t.C:
		}
		next := interval
		if err := r.Sync(ctx); err != nil && ctx.Err() == nil {
			next = time.Second
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		t.Reset(next)
	}
}

// Stats returns the engine's view of a network's peers.
func (r *Reconciler) Stats(networkID string) ([]wgengine.PeerStats, error) {
	if r.eng == nil {
		return nil, wgengine.ErrUnsupported
	}
	return r.eng.Stats(networkID)
}

// EngineName is the backend in use, or "none".
func (r *Reconciler) EngineName() string {
	if r.eng == nil {
		return "none"
	}
	return r.eng.Name()
}
