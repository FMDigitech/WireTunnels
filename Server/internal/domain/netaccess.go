// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
)

// What peers can reach through the server (stage T4, PROGETTO-WTD.md 7, threat M12). The
// network sets the defaults; each peer can override them. Without anything enabled, a peer
// reaches only the server (ping and the network API).

// NetworkAccess holds the defaults of a network.
type NetworkAccess struct {
	// Internet: peers go out to Internet through the server (full tunnel, with NAT).
	Internet bool `json:"internet"`
	// LAN: peers reach LANPrefixes, the networks behind the server (e.g. the home LAN).
	LAN         bool     `json:"lan"`
	LANPrefixes []string `json:"lan_prefixes"`
	// LANRouted turns off NAT towards the LAN: the LAN then sees the peers' own addresses and its
	// router needs a route back to the subnet. Default false: peers appear with the server's
	// address, which works with any home router.
	LANRouted bool `json:"lan_routed"`
	// PeerToPeer: peers of the network reach each other (both must have it).
	PeerToPeer bool `json:"peer_to_peer"`
}

// PeerAccess overrides the network defaults for one peer; nil follows the network.
type PeerAccess struct {
	Internet   *bool `json:"internet"`
	LAN        *bool `json:"lan"`
	PeerToPeer *bool `json:"peer_to_peer"`
}

// EffectiveAccess is what a peer can reach once defaults and overrides are combined.
type EffectiveAccess struct {
	Internet   bool `json:"internet"`
	LAN        bool `json:"lan"`
	PeerToPeer bool `json:"peer_to_peer"`
}

func effective(n NetworkAccess, hasLAN bool, o PeerAccess) EffectiveAccess {
	pick := func(o *bool, d bool) bool {
		if o != nil {
			return *o
		}
		return d
	}
	return EffectiveAccess{
		Internet:   pick(o.Internet, n.Internet),
		LAN:        pick(o.LAN, n.LAN) && hasLAN,
		PeerToPeer: pick(o.PeerToPeer, n.PeerToPeer),
	}
}

func nullBool(v sql.NullInt64) *bool {
	if !v.Valid {
		return nil
	}
	b := v.Int64 == 1
	return &b
}

func nullInt(b *bool) any {
	if b == nil {
		return nil
	}
	return boolInt(*b)
}

// MaxLANPrefixes bounds the LAN list of a network.
const MaxLANPrefixes = 16

// reserved are destinations that can never be a LAN behind the server.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
}

// validateAccess checks and normalises an access policy for a network with this subnet.
// others are the other networks (skip is the network being changed).
func validateAccess(in NetworkAccess, subnet netip.Prefix, others []Network, skip string) (NetworkAccess, error) {
	out := in
	if len(in.LANPrefixes) > MaxLANPrefixes {
		return out, invalid("at most %d LAN prefixes", MaxLANPrefixes)
	}
	var ps []netip.Prefix
	for _, s := range in.LANPrefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return out, invalid("lan_prefixes: %q is not an IPv4 network such as 192.168.1.0/24", s)
		}
		if p.Masked() != p {
			return out, invalid("lan_prefixes: %s has host bits set; did you mean %s?", s, p.Masked())
		}
		if p.Bits() < 8 {
			return out, invalid("lan_prefixes: %s is too wide; to give Internet access use internet: true", s)
		}
		for _, r := range reserved {
			if p.Overlaps(r) {
				return out, invalid("lan_prefixes: %s is a reserved range, not a LAN", s)
			}
		}
		if p.Overlaps(subnet) {
			return out, invalid("lan_prefixes: %s overlaps the network's own subnet %s", s, subnet)
		}
		for _, o := range others {
			if o.ID == skip {
				continue
			}
			if os, _ := netip.ParsePrefix(o.Subnet); os.Overlaps(p) {
				return out, conflict("lan_prefixes: %s overlaps network %q (%s): networks stay isolated", s, o.Name, o.Subnet)
			}
		}
		for _, q := range ps {
			if q.Overlaps(p) {
				return out, invalid("lan_prefixes: %s and %s overlap", q, p)
			}
		}
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].Addr().Less(ps[j].Addr()) })
	out.LANPrefixes = []string{}
	for _, p := range ps {
		out.LANPrefixes = append(out.LANPrefixes, p.String())
	}
	if in.LAN && len(ps) == 0 {
		return out, invalid("lan: true needs at least one network in lan_prefixes")
	}
	return out, nil
}

// UpdateNetworkAccess replaces the access policy of a network.
func (s *Service) UpdateNetworkAccess(ctx context.Context, actor, networkID string, in NetworkAccess) (Network, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := s.GetNetwork(ctx, networkID)
	if err != nil {
		return n, err
	}
	all, err := s.listNetworks(ctx, s.db)
	if err != nil {
		return n, err
	}
	a, err := validateAccess(in, netip.MustParsePrefix(n.Subnet), all, n.ID)
	if err != nil {
		return n, err
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		lanJSON, _ := json.Marshal(a.LANPrefixes)
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET internet = ?, lan = ?, lan_prefixes = ?, lan_nat = ?,
			peer_to_peer = ?, updated_at = ? WHERE id = ?`, boolInt(a.Internet), boolInt(a.LAN), string(lanJSON),
			boolInt(!a.LANRouted), boolInt(a.PeerToPeer), ts(now), n.ID); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "network.access", n.ID, "", map[string]any{"from": n.Access, "to": a})
	})
	if err != nil {
		return n, err
	}
	return s.GetNetwork(ctx, n.ID)
}

// UpdatePeerAccess replaces the overrides of a peer of networkID.
func (s *Service) UpdatePeerAccess(ctx context.Context, actor, networkID, peerID string, in PeerAccess) (Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.PeerInNetwork(ctx, networkID, peerID)
	if err != nil {
		return p, err
	}
	if p.State == StateRevoked {
		return p, badState("the peer is revoked")
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE peers SET internet = ?, lan = ?, peer_to_peer = ?, updated_at = ?
			WHERE id = ? AND network_id = ?`, nullInt(in.Internet), nullInt(in.LAN), nullInt(in.PeerToPeer), ts(now),
			p.ID, networkID); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "peer.access", networkID, p.ID, map[string]any{"from": p.Access, "to": in})
	})
	if err != nil {
		return p, err
	}
	return s.PeerInNetwork(ctx, networkID, p.ID)
}

// PeerConfig returns the current client configuration of a peer (it changes with the access
// policy, so the app fetches it again after a change).
func (s *Service) PeerConfig(ctx context.Context, networkID, peerID string) (ClientConfig, error) {
	p, err := s.PeerInNetwork(ctx, networkID, peerID)
	if err != nil {
		return ClientConfig{}, err
	}
	if p.State == StateRevoked {
		return ClientConfig{}, badState("the peer is revoked")
	}
	n, err := s.GetNetwork(ctx, networkID)
	if err != nil {
		return ClientConfig{}, err
	}
	return clientConfig(n, p), nil
}

// UpdateNetworkEndpoint changes the address devices use to reach the server (for example from
// the private address used at setup to the public one). New client configurations use it at
// once; devices already set up keep the address they have until they get a new configuration.
func (s *Service) UpdateNetworkEndpoint(ctx context.Context, actor, networkID, endpointHost string) (Network, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := s.GetNetwork(ctx, networkID)
	if err != nil {
		return n, err
	}
	host := strings.TrimSpace(endpointHost)
	if _, err := netip.ParseAddr(host); err != nil && (len(host) > 253 || !hostRE.MatchString(host)) {
		return n, invalid("endpoint_host must be a host name or an IP address, without scheme or port")
	}
	if host == n.EndpointHost {
		return n, nil
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET endpoint_host = ?, updated_at = ? WHERE id = ?`, host, ts(now), n.ID); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "network.endpoint", n.ID, "", map[string]any{"from": n.EndpointHost, "to": host})
	})
	if err != nil {
		return n, err
	}
	return s.GetNetwork(ctx, n.ID)
}

// UpdateNetworkPort changes the UDP port the network listens on. The interface moves to it at
// the next reconcile; every device already set up keeps the old port in its Endpoint and cannot
// connect until it gets a new configuration. The port must be published by the container too.
func (s *Service) UpdateNetworkPort(ctx context.Context, actor, networkID string, port int) (Network, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := s.GetNetwork(ctx, networkID)
	if err != nil {
		return n, err
	}
	if port < 1 || port > 65535 {
		return n, invalid("listen_port must be between 1 and 65535")
	}
	if port == n.ListenPort {
		return n, nil
	}
	existing, err := s.listNetworks(ctx, s.db)
	if err != nil {
		return n, err
	}
	for _, o := range existing {
		if o.ID != n.ID && o.ListenPort == port {
			return n, conflict("UDP port %d is already used by network %q", port, o.Name)
		}
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET listen_port = ?, updated_at = ? WHERE id = ?`, port, ts(now), n.ID); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "network.port", n.ID, "", map[string]any{"from": n.ListenPort, "to": port})
	})
	if err != nil {
		return n, err
	}
	return s.GetNetwork(ctx, n.ID)
}
