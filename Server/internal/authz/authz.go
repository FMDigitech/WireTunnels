// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package authz is the only place that decides what an identity may do (PROGETTO-WTD.md 5.3,
// threat M5). It has no state and no I/O: the API builds an Identity, asks Can for one network
// and one action, and also filters every query by the networks the identity can see.
package authz

import (
	"context"
	"fmt"
	"time"
)

// Role of an identity on one network.
type Role string

const (
	RoleAdmin    Role = "admin"    // runs the network's devices; what removes or grants is the owner's
	RoleOperator Role = "operator" // adds, suspends and resumes peers
	RoleViewer   Role = "viewer"   // lists, state and audit
	// RoleMember (T8) is a person's token: it reads and changes only that person's devices
	// (CanPeer), never the network, other devices, tokens or the audit log. wtd gives it only
	// when an access request is confirmed for a person; ParseRole does not accept it.
	RoleMember Role = "member"
)

// ParseRole accepts the three network roles a token can be created with.
func ParseRole(s string) (Role, error) {
	switch r := Role(s); r {
	case RoleAdmin, RoleOperator, RoleViewer:
		return r, nil
	}
	return "", fmt.Errorf("role must be admin, operator or viewer, not %q", s)
}

func (r Role) rank() int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	}
	return 0
}

// AtLeast reports whether r includes everything o can do.
func (r Role) AtLeast(o Role) bool { return o != roleOwner && r.rank() >= o.rank() && r.rank() > 0 }

// Action is something done on one network.
type Action int

const (
	ReadNetwork   Action = iota + 1 // network detail, peers, stats
	WritePeers                      // add, suspend, resume, revoke
	ReadAudit                       // the network's audit events
	ManageTokens                    // see the tokens limited to this network
	ManageNetwork                   // the persons and the peers' access overrides
	// What follows is the owner's alone, whatever the role.
	RemovePeers      // revoke devices and disable persons (a member may leave with its own)
	GrantAccess      // create tokens and invite administrators
	ConfigureNetwork // the network's access policy, endpoint and port: they touch every device
)

func (a Action) minRole() Role {
	switch a {
	case ReadNetwork, ReadAudit:
		return RoleViewer
	case WritePeers:
		return RoleOperator
	case ManageTokens, ManageNetwork:
		return RoleAdmin
	case RemovePeers, GrantAccess, ConfigureNetwork:
		return roleOwner
	}
	return "" // unknown actions are refused
}

// roleOwner is the minimum of the actions no network role reaches.
const roleOwner Role = "owner"

// Identity is who is calling, as established by authentication.
type Identity struct {
	// Actor is written in the audit log, e.g. "token 1b2c… (Laptop)" or "control-socket uid=0".
	Actor string
	// TokenID is empty for the local control socket.
	TokenID string
	// Owner can do everything, on every network and on the server itself (creating networks,
	// owner tokens, reading the whole audit log). The local control socket is an owner: whoever
	// can open it can already read the key files.
	Owner bool
	// Grants maps network IDs to the role on that network. Ignored for owners.
	Grants map[string]Role
	// PeerID is the only device the token works through, if it is bound to one.
	PeerID string
	// PersonID is the person a member token acts for (T8); empty otherwise.
	PersonID string
	// OwnDeviceOnly: a member token that may remove only the device it is bound to.
	OwnDeviceOnly bool
	// ExpiresAt is when the token expires (zero for the control socket). Tokens created with
	// this identity do not outlive it.
	ExpiresAt time.Time
}

type ctxKey struct{}

// WithIdentity attaches the authenticated identity to a request context.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext returns the identity, or ok=false if authentication did not run: callers then
// refuse the request (fail closed).
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(Identity)
	return id, ok
}

// Decision is the outcome of Can.
type Decision int

const (
	// Allow: go ahead.
	Allow Decision = iota
	// Hidden: the identity has no access to the network at all. The API answers as if the
	// network (or peer) did not exist, so its existence does not leak to other networks.
	Hidden
	// Forbidden: the identity can see the network but its role does not allow the action.
	Forbidden
)

// Can decides whether id may perform a on the network networkID.
func Can(id Identity, networkID string, a Action) Decision {
	min := a.minRole()
	if min == "" {
		return Forbidden
	}
	if id.Owner {
		return Allow
	}
	r, ok := id.Grants[networkID]
	if !ok || networkID == "" {
		return Hidden
	}
	if !r.AtLeast(min) {
		return Forbidden
	}
	return Allow
}

// Sees reports whether id can see networkID at all (used to filter lists).
func Sees(id Identity, networkID string) bool { return Can(id, networkID, ReadNetwork) == Allow }

// Visible returns the networks id can see for action a, or all=true for owners. Queries that
// list across networks use it as their filter.
func Visible(id Identity, a Action) (all bool, networks []string) {
	if id.Owner {
		return true, nil
	}
	for n := range id.Grants {
		if Can(id, n, a) == Allow {
			networks = append(networks, n)
		}
	}
	return false, networks
}

// CanSeeToken reports whether id may see a token with this scope: owners always, anyone its
// own, a network admin the non-owner tokens whose every grant is on a network it administers.
func CanSeeToken(id Identity, tokenID string, owner bool, grants map[string]Role) bool {
	if id.Owner || (tokenID != "" && tokenID == id.TokenID) {
		return true
	}
	if owner || len(grants) == 0 {
		return false
	}
	for n := range grants {
		if Can(id, n, ManageTokens) != Allow {
			return false
		}
	}
	return true
}

// CanRevokeToken reports whether id may revoke a token: owners any, anyone else only its own.
func CanRevokeToken(id Identity, tokenID string) bool {
	return id.Owner || (tokenID != "" && tokenID == id.TokenID)
}

// Manager names id as the administrator of the devices it adds: its own device if the token is
// bound to one, which survives a new token for it, otherwise the token. Empty unless id
// administers networkID without being an owner.
func Manager(id Identity, networkID string) string {
	if id.Owner || id.Grants[networkID] != RoleAdmin {
		return ""
	}
	if id.PeerID != "" {
		return id.PeerID
	}
	return id.TokenID
}

// CanTouch guards what the role would allow but belongs to someone else: an owner's devices and
// the suspensions it decided (ownerOnly), and another administrator's devices (managedBy).
func CanTouch(id Identity, networkID string, ownerOnly bool, managedBy string) Decision {
	if !id.Owner && (ownerOnly || (managedBy != "" && managedBy != Manager(id, networkID))) {
		return Forbidden
	}
	return Allow
}

// CanRemove guards the revocation of a device a member token would otherwise be allowed.
func CanRemove(id Identity, peerID string) Decision {
	if !id.Owner && id.OwnDeviceOnly && peerID != id.PeerID {
		return Forbidden
	}
	return Allow
}

// CanPeer decides on one device. The network rule comes first; a member may also read and
// change the devices of its own person, and nothing else: other devices are Hidden, as if
// they did not exist.
func CanPeer(id Identity, networkID, ownerPerson string, a Action) Decision {
	d := Can(id, networkID, a)
	if d == Allow || !IsMember(id, networkID) {
		return d
	}
	if ownerPerson != "" && ownerPerson == id.PersonID && (a == ReadNetwork || a == WritePeers || a == RemovePeers) {
		return Allow
	}
	return Hidden
}

// IsMember reports whether id acts on networkID only as a person's member token.
func IsMember(id Identity, networkID string) bool {
	return !id.Owner && id.PersonID != "" && id.Grants[networkID] == RoleMember
}
