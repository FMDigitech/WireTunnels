// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package wgengine

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"wtd/internal/secrets"
)

// Userspace runs wireguard-go inside wtd. It needs CAP_NET_ADMIN and /dev/net/tun.
type Userspace struct {
	log *slog.Logger
	mu  sync.Mutex
	ifs map[string]*usInterface
}

type usInterface struct {
	name    string
	dev     *device.Device
	port    int
	address netip.Prefix
	pub     PublicKey
}

// NewUserspace returns the userspace engine.
func NewUserspace(log *slog.Logger) (Engine, error) {
	return &Userspace{log: log, ifs: map[string]*usInterface{}}, nil
}

func (u *Userspace) Name() string { return "userspace" }

func (u *Userspace) Apply(n Network, peers []Peer) error {
	if err := validate(n); err != nil {
		return err
	}
	pub, err := PublicFromPrivate(n.PrivateKey)
	if err != nil {
		return err
	}
	if n.MTU == 0 {
		n.MTU = DefaultMTU
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	ifc, ok := u.ifs[n.ID]
	if ok && ifc.name != n.Interface {
		u.closeLocked(n.ID)
		ok = false
	}
	if !ok {
		ifc, err = u.create(n)
		if err != nil {
			return err
		}
		u.ifs[n.ID] = ifc
	}
	if ifc.pub != pub {
		if err := setPrivateKey(ifc.dev, n.PrivateKey); err != nil {
			return err
		}
		ifc.pub = pub
	}
	if ifc.port != n.ListenPort {
		if err := ifc.dev.IpcSet(fmt.Sprintf("listen_port=%d\n", n.ListenPort)); err != nil {
			return fmt.Errorf("setting the listen port: %w", err)
		}
		ifc.port = n.ListenPort
	}
	if ifc.address != n.Address {
		if err := setAddress(ifc.name, n.Address, ifc.address); err != nil {
			return err
		}
		ifc.address = n.Address
	}
	return syncPeers(ifc.dev, peers)
}

func (u *Userspace) create(n Network) (*usInterface, error) {
	t, err := tun.CreateTUN(n.Interface, n.MTU)
	if err != nil {
		return nil, fmt.Errorf("creating interface %s (needs CAP_NET_ADMIN and /dev/net/tun): %w", n.Interface, err)
	}
	if release, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil && brokenTCPChecksums(string(release)) {
		u.log.Info("computing TCP checksums again: this kernel delivers forwarded packets with wrong ones", "interface", n.Interface)
		t = checksumTUN{t}
	}
	logger := &device.Logger{
		Verbosef: func(f string, a ...any) { u.log.Debug(fmt.Sprintf(f, a...), "interface", n.Interface) },
		Errorf:   func(f string, a ...any) { u.log.Warn(fmt.Sprintf(f, a...), "interface", n.Interface) },
	}
	dev := device.NewDevice(t, conn.NewDefaultBind(), logger)
	ifc := &usInterface{name: n.Interface, dev: dev}
	fail := func(err error) (*usInterface, error) {
		dev.Close()
		return nil, err
	}
	if err := setPrivateKey(dev, n.PrivateKey); err != nil {
		return fail(err)
	}
	if err := dev.IpcSet(fmt.Sprintf("listen_port=%d\n", n.ListenPort)); err != nil {
		return fail(fmt.Errorf("listening on UDP port %d: %w", n.ListenPort, err))
	}
	if err := dev.Up(); err != nil {
		return fail(err)
	}
	if err := setAddress(n.Interface, n.Address, netip.Prefix{}); err != nil {
		return fail(err)
	}
	ifc.port, ifc.address = n.ListenPort, n.Address
	ifc.pub, _ = PublicFromPrivate(n.PrivateKey)
	u.log.Info("interface up", "interface", n.Interface, "engine", "userspace", "port", n.ListenPort, "address", n.Address.String())
	return ifc, nil
}

// setPrivateKey hands the key to wireguard-go without going through the text protocol.
func setPrivateKey(dev *device.Device, k secrets.Secret) error {
	var sk device.NoisePrivateKey
	copy(sk[:], k.Bytes())
	defer secrets.Zero(sk[:])
	if err := dev.SetPrivateKey(sk); err != nil {
		return fmt.Errorf("setting the server key: %w", err)
	}
	return nil
}

func setAddress(ifname string, addr, old netip.Prefix) error {
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		return fmt.Errorf("finding interface %s: %w", ifname, err)
	}
	if old.IsValid() && old != addr {
		netlink.AddrDel(link, &netlink.Addr{IPNet: prefixToIPNet(old)})
	}
	if err := netlink.AddrReplace(link, &netlink.Addr{IPNet: prefixToIPNet(addr)}); err != nil {
		return fmt.Errorf("setting address %s on %s: %w", addr, ifname, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bringing %s up: %w", ifname, err)
	}
	return nil
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// syncPeers removes peers that are not desired (with their session keys) and adds or updates
// the others. Existing peers keep their sessions: only their allowed IPs are replaced.
func syncPeers(dev *device.Device, peers []Peer) error {
	want := map[PublicKey]Peer{}
	for _, p := range peers {
		want[p.PublicKey] = p
	}
	current, err := readState(dev)
	if err != nil {
		return err
	}
	for _, s := range current {
		if _, ok := want[s.PublicKey]; !ok {
			dev.RemovePeer(device.NoisePublicKey(s.PublicKey))
		}
	}
	var b strings.Builder
	for _, p := range peers {
		fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\n", hex.EncodeToString(p.PublicKey[:]))
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a.String())
		}
	}
	if b.Len() == 0 {
		return nil
	}
	if err := dev.IpcSet(b.String()); err != nil {
		return fmt.Errorf("configuring peers: %w", err)
	}
	return nil
}

func (u *Userspace) Remove(id string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closeLocked(id)
	return nil
}

func (u *Userspace) closeLocked(id string) {
	if ifc, ok := u.ifs[id]; ok {
		ifc.dev.Close()
		delete(u.ifs, id)
		u.log.Info("interface down", "interface", ifc.name)
	}
}

func (u *Userspace) Stats(id string) ([]PeerStats, error) {
	u.mu.Lock()
	ifc, ok := u.ifs[id]
	u.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("network %s is not running", id)
	}
	return readState(ifc.dev)
}

func (u *Userspace) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	for id := range u.ifs {
		u.closeLocked(id)
	}
	return nil
}

// readState reads peers through the text protocol, dropping the private key line as it goes.
// Known limit: wireguard-go formats that line in a pooled buffer of its own, which we cannot
// clear.
func readState(dev *device.Device) ([]PeerStats, error) {
	w := &uapiReader{}
	if err := dev.IpcGetOperation(w); err != nil {
		return nil, err
	}
	w.flush()
	return w.peers, nil
}

var _ Engine = (*Userspace)(nil)
