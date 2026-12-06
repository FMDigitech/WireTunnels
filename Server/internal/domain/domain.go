// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

// Package domain holds the rules for networks and peers: validation, address allocation and
// quarantine, the peer life cycle and the audit trail. Every change and its audit event are
// written in one transaction. See PROGETTO-WTD.md, sections 4 and 6.
package domain

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"wtd/internal/secrets"
	"wtd/internal/store"
	"wtd/internal/wgengine"
)

// Kind classifies errors for the API.
type Kind int

const (
	KindInvalid Kind = iota + 1
	KindNotFound
	KindConflict
	KindState
	KindUnauthorized
)

// Error is a domain error with a message meant for the administrator.
type Error struct {
	Kind Kind
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func invalid(f string, a ...any) error  { return &Error{KindInvalid, fmt.Sprintf(f, a...)} }
func notFound(f string, a ...any) error { return &Error{KindNotFound, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{KindConflict, fmt.Sprintf(f, a...)} }
func badState(f string, a ...any) error { return &Error{KindState, fmt.Sprintf(f, a...)} }

// IsKind reports whether err is a domain error of kind k.
func IsKind(err error, k Kind) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == k
}

// Peer states.
const (
	StateActive    = "active"
	StateSuspended = "suspended"
	StateRevoked   = "revoked"
)

// PersistentKeepalive suggested to clients, in seconds.
const PersistentKeepalive = 25

// Network as stored.
type Network struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	Subnet          string        `json:"subnet"`
	ServerAddress   string        `json:"server_address"`
	ListenPort      int           `json:"listen_port"`
	EndpointHost    string        `json:"endpoint_host"`
	DNS             []string      `json:"dns"`
	Interface       string        `json:"interface"`
	ServerPublicKey string        `json:"server_public_key"`
	QuarantineHours int           `json:"quarantine_hours"`
	Access          NetworkAccess `json:"access"`
	State           string        `json:"state"`
	CreatedAt       time.Time     `json:"created_at"`
	UpdatedAt       time.Time     `json:"updated_at"`
}

// Peer as stored.
type Peer struct {
	ID        string     `json:"id"`
	NetworkID string     `json:"network_id"`
	Name      string     `json:"name"`
	PublicKey string     `json:"public_key"`
	Address   string     `json:"address"`
	State     string     `json:"state"`
	Note      string     `json:"note"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	// PersonID is the person who owns the device (T8); empty for devices of the administrators.
	PersonID string `json:"person_id,omitempty"`
	// OwnerDevice: added by an owner for neither a person nor an invited administrator. Only an
	// owner may suspend, change or revoke it.
	OwnerDevice bool `json:"owner_device"`
	// SuspendedByOwner: suspended by an owner, so only an owner resumes it.
	SuspendedByOwner bool `json:"suspended_by_owner"`
	// ManagedBy names the administrator whose device this is (empty: none): no other
	// administrator touches it.
	ManagedBy string `json:"managed_by,omitempty"`
	// Access overrides the network defaults (null: follow the network).
	Access PeerAccess `json:"access"`
	// Effective is what the peer can reach now, network defaults and overrides combined.
	Effective EffectiveAccess `json:"effective_access"`
}

// ClientConfig is everything a client needs besides its own private key, which never leaves
// the device (principle 4).
type ClientConfig struct {
	Address             string   `json:"address"`
	DNS                 []string `json:"dns"`
	ServerPublicKey     string   `json:"server_public_key"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

// NewNetwork is the input of CreateNetwork.
type NewNetwork struct {
	Name string `json:"name"`
	// Access is optional; without it peers reach only the server and nothing else.
	Access       *NetworkAccess `json:"access"`
	Subnet       string         `json:"subnet"`
	ListenPort   int            `json:"listen_port"`
	EndpointHost string         `json:"endpoint_host"`
	DNS          []string       `json:"dns"`
}

// NewPeer is the input of AddPeer.
type NewPeer struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Note      string `json:"note"`
	// PersonID is set by the API from a member's identity, never from the request body.
	PersonID string `json:"-"`
	// ByOwner is set by the API when an owner adds the device, never from the request body.
	ByOwner bool `json:"-"`
	// ManagedBy is set by the API from an administrator's identity, never from the body.
	ManagedBy string `json:"-"`
}

// Service implements the rules on top of the store.
type Service struct {
	db      *sql.DB
	keysDir string
	now     func() time.Time
	// writes are serialised: allocation of addresses, ports and interface names stays simple
	// and race-free.
	mu sync.Mutex
	// refused bounds the audit events of refused requests.
	refused refusals
}

// NewService returns the domain service. keysDir holds one 0600 key file per network.
func NewService(s *store.Store, keysDir string) *Service {
	return &Service{db: s.DB, keysDir: keysDir, now: func() time.Time { return time.Now().UTC() }}
}

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

var nameRE = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._'()-]{0,63}$`)
var hostRE = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func checkName(what, n string) error {
	if !nameRE.MatchString(n) || strings.TrimSpace(n) != n {
		return invalid("%s name must be 1 to 64 letters, digits, spaces or . _ ' ( ) -, starting with a letter or digit", what)
	}
	return nil
}

// --- networks ------------------------------------------------------------------------------------

// CreateNetwork validates the input, creates the server key file and stores the network.
func (s *Service) CreateNetwork(ctx context.Context, actor string, in NewNetwork) (Network, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkName("network", in.Name); err != nil {
		return Network{}, err
	}
	subnet, err := netip.ParsePrefix(in.Subnet)
	if err != nil || !subnet.Addr().Is4() || subnet.Masked() != subnet {
		return Network{}, invalid("subnet must be an IPv4 network such as 10.66.0.0/24")
	}
	if subnet.Bits() < 16 || subnet.Bits() > 30 {
		return Network{}, invalid("subnet length must be between /16 and /30")
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return Network{}, invalid("listen_port must be between 1 and 65535")
	}
	host := strings.TrimSpace(in.EndpointHost)
	if _, err := netip.ParseAddr(host); err != nil && (len(host) > 253 || !hostRE.MatchString(host)) {
		return Network{}, invalid("endpoint_host must be a host name or an IP address, without scheme or port")
	}
	dns := []string{}
	for _, d := range in.DNS {
		a, err := netip.ParseAddr(d)
		if err != nil {
			return Network{}, invalid("dns: %q is not an IP address", d)
		}
		dns = append(dns, a.String())
	}

	existing, err := s.listNetworks(ctx, s.db)
	if err != nil {
		return Network{}, err
	}
	access := NetworkAccess{LANPrefixes: []string{}}
	if in.Access != nil {
		if access, err = validateAccess(*in.Access, subnet, existing, ""); err != nil {
			return Network{}, err
		}
	}
	for _, n := range existing {
		for _, lp := range n.Access.LANPrefixes {
			if p, _ := netip.ParsePrefix(lp); p.Overlaps(subnet) {
				return Network{}, conflict("subnet %s overlaps a LAN prefix of network %q (%s)", subnet, n.Name, lp)
			}
		}
	}
	usedIf := map[string]bool{}
	for _, n := range existing {
		if n.Name == in.Name {
			return Network{}, conflict("a network named %q already exists", in.Name)
		}
		if n.ListenPort == in.ListenPort {
			return Network{}, conflict("UDP port %d is already used by network %q", in.ListenPort, n.Name)
		}
		if p, _ := netip.ParsePrefix(n.Subnet); p.Overlaps(subnet) {
			return Network{}, conflict("subnet %s overlaps network %q (%s)", subnet, n.Name, n.Subnet)
		}
		usedIf[n.Interface] = true
	}
	ifname := ""
	for i := 0; i < 1000; i++ {
		if c := fmt.Sprintf("wtd%d", i); !usedIf[c] {
			ifname = c
			break
		}
	}
	if ifname == "" {
		return Network{}, conflict("too many networks")
	}

	id := newUUID()
	priv, err := wgengine.GeneratePrivateKey()
	if err != nil {
		return Network{}, err
	}
	defer priv.Zero()
	pub, err := wgengine.PublicFromPrivate(priv)
	if err != nil {
		return Network{}, err
	}
	keyPath := s.networkKeyPath(id)
	if err := writeKeyFile(keyPath, priv); err != nil {
		return Network{}, fmt.Errorf("writing the server key: %w", err)
	}
	now := s.now()
	n := Network{
		ID: id, Name: in.Name, Subnet: subnet.String(), ServerAddress: subnet.Addr().Next().String(),
		ListenPort: in.ListenPort, EndpointHost: host, DNS: dns, Interface: ifname,
		ServerPublicKey: pub.String(), QuarantineHours: 24, State: "active", CreatedAt: now, UpdatedAt: now,
		Access: access,
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		dnsJSON, _ := json.Marshal(n.DNS)
		lanJSON, _ := json.Marshal(n.Access.LANPrefixes)
		_, err := tx.ExecContext(ctx, `INSERT INTO networks (id, name, subnet, server_address, listen_port,
			endpoint_host, dns, interface_name, server_public_key, quarantine_hours, state, created_at, updated_at,
			internet, lan, lan_prefixes, lan_nat, peer_to_peer)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			n.ID, n.Name, n.Subnet, n.ServerAddress, n.ListenPort, n.EndpointHost, string(dnsJSON),
			n.Interface, n.ServerPublicKey, n.QuarantineHours, n.State, ts(now), ts(now),
			boolInt(n.Access.Internet), boolInt(n.Access.LAN), string(lanJSON), boolInt(!n.Access.LANRouted), boolInt(n.Access.PeerToPeer))
		if err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "network.create", n.ID, "", map[string]any{
			"name": n.Name, "subnet": n.Subnet, "listen_port": n.ListenPort, "access": n.Access})
	})
	if err != nil {
		os.Remove(keyPath)
		return Network{}, err
	}
	return n, nil
}

func (s *Service) networkKeyPath(id string) string {
	return filepath.Join(s.keysDir, NetworkKeyFile(id))
}

func writeKeyFile(path string, k secrets.Secret) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(k.Bytes()); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// NetworkKey loads the server private key of a network with the same checks as the store key.
func (s *Service) NetworkKey(id string) (secrets.Secret, error) {
	return secrets.LoadKeyFile(s.networkKeyPath(id))
}

// ListNetworks returns all networks by name.
func (s *Service) ListNetworks(ctx context.Context) ([]Network, error) {
	return s.listNetworks(ctx, s.db)
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

const networkCols = `id, name, subnet, server_address, listen_port, endpoint_host, dns, interface_name,
	server_public_key, quarantine_hours, state, created_at, updated_at, internet, lan, lan_prefixes, lan_nat, peer_to_peer`

func (s *Service) listNetworks(ctx context.Context, q querier) ([]Network, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+networkCols+` FROM networks ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Network
	for rows.Next() {
		n, err := scanNetwork(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// GetNetwork returns one network.
func (s *Service) GetNetwork(ctx context.Context, id string) (Network, error) {
	n, err := scanNetwork(s.db.QueryRowContext(ctx, `SELECT `+networkCols+` FROM networks WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Network{}, notFound("network %s not found", id)
	}
	return n, err
}

type scanner interface{ Scan(...any) error }

func scanNetwork(r scanner) (Network, error) {
	var n Network
	var dns, created, updated, lanPrefixes string
	var internet, lan, lanNAT, p2p int
	err := r.Scan(&n.ID, &n.Name, &n.Subnet, &n.ServerAddress, &n.ListenPort, &n.EndpointHost, &dns,
		&n.Interface, &n.ServerPublicKey, &n.QuarantineHours, &n.State, &created, &updated,
		&internet, &lan, &lanPrefixes, &lanNAT, &p2p)
	if err != nil {
		return n, err
	}
	n.Access = NetworkAccess{Internet: internet == 1, LAN: lan == 1, LANRouted: lanNAT == 0, PeerToPeer: p2p == 1}
	json.Unmarshal([]byte(lanPrefixes), &n.Access.LANPrefixes)
	if n.Access.LANPrefixes == nil {
		n.Access.LANPrefixes = []string{}
	}
	json.Unmarshal([]byte(dns), &n.DNS)
	if n.DNS == nil {
		n.DNS = []string{}
	}
	n.CreatedAt, n.UpdatedAt = parseTS(created), parseTS(updated)
	return n, nil
}

// --- peers ---------------------------------------------------------------------------------------

// AddPeer registers a peer with the public key generated on its device and allocates an
// address. It returns the configuration the client needs (no private key: there is none here).
func (s *Service) AddPeer(ctx context.Context, actor, networkID string, in NewPeer) (Peer, ClientConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkName("peer", in.Name); err != nil {
		return Peer{}, ClientConfig{}, err
	}
	if len(in.Note) > 500 {
		return Peer{}, ClientConfig{}, invalid("note must be at most 500 characters")
	}
	key, err := wgengine.ParsePublicKey(in.PublicKey)
	if err != nil {
		return Peer{}, ClientConfig{}, invalid("public_key: %v", err)
	}
	n, err := s.GetNetwork(ctx, networkID)
	if err != nil {
		return Peer{}, ClientConfig{}, err
	}
	var p Peer
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		// A person is set only when a member adds its own device.
		if in.PersonID != "" {
			if err := checkPersonMayAdd(ctx, tx, n.ID, in.PersonID, s.now()); err != nil {
				return err
			}
		}
		p, err = s.insertPeer(ctx, tx, actor, n, in.Name, key, in.Note, in.PersonID, in.ByOwner && in.PersonID == "", nil)
		if err == nil && in.PersonID == "" {
			err = setManager(ctx, tx, &p, in.ManagedBy)
		}
		return err
	})
	if err != nil {
		return Peer{}, ClientConfig{}, err
	}
	return p, clientConfig(n, p), nil
}

// checkKeyFree refuses a server key and a key already used by a live peer (M25: a substituted
// request must not take over an existing device).
func checkKeyFree(ctx context.Context, q querier, key wgengine.PublicKey) error {
	var count int
	q.QueryRowContext(ctx, `SELECT count(*) FROM networks WHERE server_public_key = ?`, key.String()).Scan(&count)
	if count > 0 {
		return invalid("public_key is the key of a server, not of a device")
	}
	q.QueryRowContext(ctx, `SELECT count(*) FROM peers WHERE public_key = ? AND state != 'revoked'`, key.String()).Scan(&count)
	if count > 0 {
		return conflict("this public key is already used by another peer: generate a new key on the device")
	}
	return nil
}

// setManager records whose a new device is among administrators.
func setManager(ctx context.Context, tx *sql.Tx, p *Peer, manager string) error {
	p.ManagedBy = manager
	_, err := tx.ExecContext(ctx, `UPDATE peers SET managed_by = ? WHERE id = ?`, manager, p.ID)
	return err
}

// insertPeer allocates an address and stores a peer inside tx. extra goes into the audit
// detail (the access request it came from, for example).
func (s *Service) insertPeer(ctx context.Context, tx *sql.Tx, actor string, n Network, name string, key wgengine.PublicKey, note, personID string, ownerDevice bool, extra map[string]any) (Peer, error) {
	if err := checkKeyFree(ctx, tx, key); err != nil {
		return Peer{}, err
	}
	now := s.now()
	addr, err := s.allocate(ctx, tx, n, now)
	if err != nil {
		return Peer{}, err
	}
	var access PeerAccess
	if personID != "" {
		if access, err = personRestrictions(ctx, tx, n.ID, personID); err != nil {
			return Peer{}, err
		}
	}
	p := Peer{ID: newUUID(), NetworkID: n.ID, Name: name, PublicKey: key.String(), Address: addr.String(),
		State: StateActive, Note: note, CreatedAt: now, UpdatedAt: now, PersonID: personID, OwnerDevice: ownerDevice,
		Access: access, Effective: effective(n.Access, len(n.Access.LANPrefixes) > 0, access)}
	if _, err := tx.ExecContext(ctx, `INSERT INTO peers (id, network_id, name, public_key, address, state, note,
		created_at, updated_at, person_id, owner_device, internet, lan, peer_to_peer)
		VALUES (?,?,?,?,?,?,?,?,?,nullif(?,''),?,?,?,?)`,
		p.ID, p.NetworkID, p.Name, p.PublicKey, p.Address, p.State, p.Note, ts(now), ts(now), personID, boolInt(ownerDevice),
		nullInt(access.Internet), nullInt(access.LAN), nullInt(access.PeerToPeer)); err != nil {
		return Peer{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO peer_keys (peer_id, public_key, added_at) VALUES (?,?,?)`,
		p.ID, p.PublicKey, ts(now)); err != nil {
		return Peer{}, err
	}
	detail := map[string]any{"name": p.Name, "address": p.Address}
	if personID != "" {
		detail["person_id"] = personID
	}
	if access != (PeerAccess{}) {
		detail["access"] = access
	}
	for k, v := range extra {
		detail[k] = v
	}
	return p, audit(ctx, tx, now, actor, "peer.create", n.ID, p.ID, detail)
}

// clientConfig follows the peer's effective access: everything through the tunnel when it may
// reach Internet (IPv6 too, so it is blocked rather than leaking outside the tunnel), otherwise
// only the subnet and the LAN prefixes it may reach.
func clientConfig(n Network, p Peer) ClientConfig {
	allowed := []string{n.Subnet}
	if p.Effective.LAN {
		allowed = append(allowed, n.Access.LANPrefixes...)
	}
	if p.Effective.Internet {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	return ClientConfig{
		Address: p.Address + "/32", DNS: n.DNS, ServerPublicKey: n.ServerPublicKey,
		Endpoint:            joinHostPort(n.EndpointHost, n.ListenPort),
		AllowedIPs:          allowed,
		PersistentKeepalive: PersistentKeepalive,
	}
}

func joinHostPort(host string, port int) string {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// allocate returns the lowest free address: not the network, server or broadcast address, not
// used by a live peer, not in quarantine.
func (s *Service) allocate(ctx context.Context, tx *sql.Tx, n Network, now time.Time) (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	rows, err := tx.QueryContext(ctx, `SELECT address FROM peers WHERE network_id = ? AND state != 'revoked'
		UNION SELECT address FROM address_quarantine WHERE network_id = ? AND until > ?`, n.ID, n.ID, ts(now))
	if err != nil {
		return netip.Addr{}, err
	}
	for rows.Next() {
		var a string
		rows.Scan(&a)
		if ip, err := netip.ParseAddr(a); err == nil {
			used[ip] = true
		}
	}
	rows.Close()
	subnet := netip.MustParsePrefix(n.Subnet)
	server := netip.MustParseAddr(n.ServerAddress)
	broadcast := lastAddr(subnet)
	for a := server.Next(); subnet.Contains(a) && a != broadcast; a = a.Next() {
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, conflict("no free address in %s (some may be in quarantine after a revocation)", n.Subnet)
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := 32 - p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << host) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// peerCols also reads the defaults of the peer's network, so every peer comes with its
// effective access.
const peerCols = `id, network_id, name, public_key, address, state, note, created_at, updated_at, revoked_at,
	internet, lan, peer_to_peer,
	(SELECT n.internet FROM networks n WHERE n.id = peers.network_id),
	(SELECT n.lan FROM networks n WHERE n.id = peers.network_id),
	(SELECT n.lan_prefixes != '[]' FROM networks n WHERE n.id = peers.network_id),
	(SELECT n.peer_to_peer FROM networks n WHERE n.id = peers.network_id), person_id, owner_device, suspended_by_owner, managed_by`

// ListPeers returns the peers of a network, revoked ones included.
func (s *Service) ListPeers(ctx context.Context, networkID string) ([]Peer, error) {
	if _, err := s.GetNetwork(ctx, networkID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+peerCols+` FROM peers WHERE network_id = ? ORDER BY created_at, id`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Peer{}
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetPeer returns one peer.
func (s *Service) GetPeer(ctx context.Context, id string) (Peer, error) {
	p, err := scanPeer(s.db.QueryRowContext(ctx, `SELECT `+peerCols+` FROM peers WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Peer{}, notFound("peer %s not found", id)
	}
	return p, err
}

func scanPeer(r scanner) (Peer, error) {
	var p Peer
	var created, updated string
	var revoked, person sql.NullString
	var oInternet, oLAN, oP2P sql.NullInt64
	var nInternet, nLAN, nHasLAN, nP2P, ownerDevice, byOwner int
	err := r.Scan(&p.ID, &p.NetworkID, &p.Name, &p.PublicKey, &p.Address, &p.State, &p.Note, &created, &updated, &revoked,
		&oInternet, &oLAN, &oP2P, &nInternet, &nLAN, &nHasLAN, &nP2P, &person, &ownerDevice, &byOwner, &p.ManagedBy)
	if err != nil {
		return p, err
	}
	p.Access = PeerAccess{Internet: nullBool(oInternet), LAN: nullBool(oLAN), PeerToPeer: nullBool(oP2P)}
	p.Effective = effective(NetworkAccess{Internet: nInternet == 1, LAN: nLAN == 1, PeerToPeer: nP2P == 1}, nHasLAN == 1, p.Access)
	p.CreatedAt, p.UpdatedAt = parseTS(created), parseTS(updated)
	p.PersonID = person.String
	p.OwnerDevice, p.SuspendedByOwner = ownerDevice == 1, byOwner == 1
	if revoked.Valid {
		t := parseTS(revoked.String)
		p.RevokedAt = &t
	}
	return p, nil
}

// Peer actions.
const (
	ActionSuspend = "suspend"
	ActionResume  = "resume"
	ActionRevoke  = "revoke"
)

// PeerInNetwork returns a peer only if it belongs to networkID: every peer query that follows
// an authorisation decision carries the network filter too (M5).
func (s *Service) PeerInNetwork(ctx context.Context, networkID, id string) (Peer, error) {
	p, err := scanPeer(s.db.QueryRowContext(ctx, `SELECT `+peerCols+` FROM peers WHERE id = ? AND network_id = ?`, id, networkID))
	if errors.Is(err, sql.ErrNoRows) {
		return Peer{}, notFound("peer %s not found", id)
	}
	return p, err
}

// ActivePeerByAddress returns the active peer of a network that has this address.
func (s *Service) ActivePeerByAddress(ctx context.Context, networkID string, addr netip.Addr) (Peer, error) {
	p, err := scanPeer(s.db.QueryRowContext(ctx, `SELECT `+peerCols+` FROM peers WHERE network_id = ? AND address = ? AND state = 'active'`,
		networkID, addr.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return Peer{}, notFound("no active peer with address %s", addr)
	}
	return p, err
}

// ChangePeerState applies suspend, resume or revoke to a peer of networkID. Revoke is final and
// puts the address in quarantine in the same transaction (PROGETTO-WTD.md 6.5). byOwner says
// whether an owner is acting: a suspension it decides is lifted only by an owner.
func (s *Service) ChangePeerState(ctx context.Context, actor, networkID, peerID, action string, byOwner bool) (Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.PeerInNetwork(ctx, networkID, peerID)
	if err != nil {
		return Peer{}, err
	}
	var to string
	switch action {
	case ActionSuspend:
		if p.State != StateActive {
			return Peer{}, badState("only an active peer can be suspended (this one is %s)", p.State)
		}
		to = StateSuspended
	case ActionResume:
		if p.State != StateSuspended {
			return Peer{}, badState("only a suspended peer can be resumed (this one is %s)", p.State)
		}
		// Checked here too, under the lock: the owner may have suspended it a moment ago.
		if p.SuspendedByOwner && !byOwner {
			return Peer{}, badState("an owner suspended this device: only an owner can resume it")
		}
		to = StateActive
	case ActionRevoke:
		if p.State == StateRevoked {
			return Peer{}, badState("the peer is already revoked; revocation is final")
		}
		// Otherwise a person would revoke the device and add the same key again.
		if p.State == StateSuspended && p.SuspendedByOwner && !byOwner {
			return Peer{}, badState("an owner suspended this device: only an owner can remove it")
		}
		to = StateRevoked
	default:
		return Peer{}, invalid("unknown action %q", action)
	}
	n, err := s.GetNetwork(ctx, p.NetworkID)
	if err != nil {
		return Peer{}, err
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if to == StateRevoked {
			if err := revokeInTx(ctx, tx, n, p, now); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `UPDATE peers SET state = ?, suspended_by_owner = ?, updated_at = ? WHERE id = ? AND network_id = ?`,
			to, boolInt(to == StateSuspended && byOwner), ts(now), p.ID, n.ID); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "peer."+action, n.ID, p.ID, map[string]any{"from": p.State, "to": to})
	})
	if err != nil {
		return Peer{}, err
	}
	return s.PeerInNetwork(ctx, n.ID, p.ID)
}

// --- desired state for the reconciler ------------------------------------------------------------

// DesiredNetwork is one network with the peers that must be on its interface.
type DesiredNetwork struct {
	Network Network
	Peers   []wgengine.Peer
	// Access is what each active peer may reach, for the firewall.
	Access []DesiredPeer
}

// DesiredPeer is the firewall view of one active peer.
type DesiredPeer struct {
	Address   netip.Addr
	Effective EffectiveAccess
}

// Desired returns every network with its active peers (suspended and revoked peers are absent,
// so the engine removes them).
func (s *Service) Desired(ctx context.Context) ([]DesiredNetwork, error) {
	nets, err := s.ListNetworks(ctx)
	if err != nil {
		return nil, err
	}
	var out []DesiredNetwork
	for _, n := range nets {
		rows, err := s.db.QueryContext(ctx, `SELECT `+peerCols+` FROM peers WHERE network_id = ? AND state = 'active'`, n.ID)
		if err != nil {
			return nil, err
		}
		d := DesiredNetwork{Network: n}
		for rows.Next() {
			p, err := scanPeer(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			key, err1 := wgengine.ParsePublicKey(p.PublicKey)
			addr, err2 := netip.ParseAddr(p.Address)
			if err1 != nil || err2 != nil {
				rows.Close()
				return nil, fmt.Errorf("invalid peer data in the store (key %q, address %q)", p.PublicKey, p.Address)
			}
			d.Peers = append(d.Peers, wgengine.Peer{PublicKey: key, AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr, 32)}})
			d.Access = append(d.Access, DesiredPeer{Address: addr, Effective: p.Effective})
		}
		rows.Close()
		out = append(out, d)
	}
	return out, nil
}

// AuditEvent as stored.
type AuditEvent struct {
	ID        int64           `json:"id"`
	At        time.Time       `json:"at"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	NetworkID string          `json:"network_id,omitempty"`
	PeerID    string          `json:"peer_id,omitempty"`
	Outcome   string          `json:"outcome"`
	Detail    json.RawMessage `json:"detail"`
}

// AuditFilter selects audit events. With All false only events of the listed networks are
// returned; events that belong to no network (tokens, the server) need All.
type AuditFilter struct {
	All      bool
	Networks []string
	Limit    int
	// Before, if not zero, returns only events older than this ID: the next page.
	Before int64
	// Outcome, if not empty, is "ok", "refused" or "failed".
	Outcome string
}

// AuditLog returns the most recent events allowed by the filter, newest first.
func (s *Service) AuditLog(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if !f.All && len(f.Networks) == 0 {
		return []AuditEvent{}, nil
	}
	conds, args := []string{"1"}, []any{}
	if !f.All {
		conds = append(conds, "network_id IN (?"+strings.Repeat(",?", len(f.Networks)-1)+")")
		for _, n := range f.Networks {
			args = append(args, n)
		}
	}
	if f.Before > 0 {
		conds = append(conds, "id < ?")
		args = append(args, f.Before)
	}
	if f.Outcome != "" {
		conds = append(conds, "outcome = ?")
		args = append(args, f.Outcome)
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, actor, action, coalesce(network_id,''), coalesce(peer_id,''),
		outcome, detail FROM audit_events WHERE `+strings.Join(conds, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		var at, detail string
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.NetworkID, &e.PeerID, &e.Outcome, &detail); err != nil {
			return nil, err
		}
		e.At, e.Detail = parseTS(at), json.RawMessage(detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- helpers -------------------------------------------------------------------------------------

func (s *Service) tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	err = s.checkCaller(ctx, tx)
	if err == nil {
		err = f(tx)
	}
	if err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func audit(ctx context.Context, tx execer, at time.Time, actor, action, networkID, peerID string, detail map[string]any) error {
	return auditOutcome(ctx, tx, at, actor, action, networkID, peerID, "ok", detail)
}

func auditOutcome(ctx context.Context, tx execer, at time.Time, actor, action, networkID, peerID, outcome string, detail map[string]any) error {
	d, _ := json.Marshal(detail)
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_events (at, actor, action, network_id, peer_id, outcome, detail)
		VALUES (?,?,?,nullif(?,''),nullif(?,''),?,?)`, ts(at), actor, action, networkID, peerID, outcome, string(d))
	return err
}

// AuditRefused records an authenticated request that authorisation refused. It is attached to
// the network concerned, so that network's admins see the attempt. The network ID may be what the
// caller sent: it is kept only if such a network exists. Repetitions are not recorded again.
func (s *Service) AuditRefused(ctx context.Context, actor, action, networkID, peerID string) error {
	if networkID != "" {
		if _, err := s.GetNetwork(ctx, networkID); IsKind(err, KindNotFound) {
			networkID = ""
		} else if err != nil {
			return err
		}
	}
	if !s.refused.record(actor, action+"|"+networkID+"|"+peerID, s.now()) {
		return nil
	}
	return auditOutcome(ctx, s.db, s.now(), actor, action, networkID, peerID, "refused", map[string]any{})
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// revokeInTx makes a revocation final: the state, the address kept out of use for the
// network's quarantine, the key retired. Used by ChangePeerState and by DisablePerson.
func revokeInTx(ctx context.Context, tx *sql.Tx, n Network, p Peer, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE peers SET state = ?, updated_at = ?, revoked_at = ? WHERE id = ? AND network_id = ?`,
		StateRevoked, ts(now), ts(now), p.ID, n.ID); err != nil {
		return err
	}
	until := now.Add(time.Duration(n.QuarantineHours) * time.Hour)
	if _, err := tx.ExecContext(ctx, `INSERT INTO address_quarantine (network_id, address, until) VALUES (?,?,?)
		ON CONFLICT (network_id, address) DO UPDATE SET until = excluded.until`, n.ID, p.Address, ts(until)); err != nil {
		return err
	}
	// Tokens born with the device (a person's, an invited administrator's) end with it.
	if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE peer_id = ? AND revoked_at IS NULL`, ts(now), p.ID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE peer_keys SET retired_at = ? WHERE peer_id = ? AND retired_at IS NULL`, ts(now), p.ID)
	return err
}
