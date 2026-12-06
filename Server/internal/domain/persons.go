// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"wtd/internal/authz"
)

// Stage T8, simple users. A person (for example someone in the family) owns devices. A person
// joins through an access request (T3): the administrator confirming it creates the person, or
// picks an existing one, and wtd gives the joining device a member token. A member token reaches
// only that person's devices, on one network, and only through one of the person's devices.
// Disabling the person revokes its tokens and its devices at once.

const (
	PersonActive   = "active"
	PersonDisabled = "disabled"
)

type Person struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	State      string     `json:"state"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	DisabledAt *time.Time `json:"disabled_at,omitempty"`
}

// PersonChoice says, when an access request is confirmed, whose device it becomes: a new person
// (NewName), an existing one (ID), another administrator of the network (Admin), or nobody (all
// empty: the confirming administrator's own device, which gets no token).
type PersonChoice struct {
	NewName string
	ID      string
	Admin   bool
	// AdminNotAfter, if not zero, caps the administrator token's expiry: it does not outlive
	// the token that invited it.
	AdminNotAfter time.Time
	// ByOwner: an owner is confirming, so a device with no person and no administrator access
	// is one of its own.
	ByOwner bool
	// ManagedBy: the administrator confirming, if one is; the device is then its own. An
	// invited administrator's Mac is its own whoever confirms.
	ManagedBy string
}

func (c PersonChoice) wanted() bool { return c.NewName != "" || c.ID != "" }

func (c PersonChoice) check() error {
	if c.Admin && c.wanted() {
		return invalid("an administrator is not a person's device: give either admin or a person")
	}
	if c.NewName != "" && c.ID != "" {
		return invalid("give either person_name (a new person) or person_id (an existing one), not both")
	}
	if c.NewName != "" {
		return checkName("person", c.NewName)
	}
	return nil
}

// MemberAccess is what the joining device receives for its person: the token's secret is shown
// only now, like every token's.
type MemberAccess struct {
	Person Person `json:"person"`
	Token  Token  `json:"token"`
	Secret string `json:"secret"`
}

// AdminAccess is what a device invited as administrator receives: a token that administers its
// network and works only through that device. Its secret is shown only now.
type AdminAccess struct {
	Token  Token  `json:"token"`
	Secret string `json:"secret"`
}

// Issued is what a confirmation gives the joining device besides its configuration: at most one
// of the two.
type Issued struct {
	Member *MemberAccess
	Admin  *AdminAccess
}

const personCols = `id, name, state, created_by, created_at, disabled_at`

func scanPerson(r scanner) (Person, error) {
	var p Person
	var created string
	var disabled sql.NullString
	if err := r.Scan(&p.ID, &p.Name, &p.State, &p.CreatedBy, &created, &disabled); err != nil {
		return p, err
	}
	p.CreatedAt = parseTS(created)
	if disabled.Valid {
		t := parseTS(disabled.String)
		p.DisabledAt = &t
	}
	return p, nil
}

// choosePerson returns the person a confirmed device belongs to. Someone who is not an owner may
// pick only a person who already has devices on the network, and none an owner suspended.
func (s *Service) choosePerson(ctx context.Context, tx *sql.Tx, actor, networkID string, c PersonChoice, now time.Time) (Person, error) {
	if c.ID != "" {
		p, err := scanPerson(tx.QueryRowContext(ctx, `SELECT `+personCols+` FROM persons WHERE id = ?`, c.ID))
		if errors.Is(err, sql.ErrNoRows) {
			return Person{}, notFound("person %s not found", c.ID)
		}
		if err != nil {
			return Person{}, err
		}
		if !c.ByOwner {
			var here int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peers WHERE network_id = ? AND person_id = ?`,
				networkID, p.ID).Scan(&here); err != nil {
				return Person{}, err
			}
			if here == 0 {
				return Person{}, notFound("person %s not found", c.ID)
			}
			held, err := heldByOwner(ctx, tx, networkID, p.ID)
			if err != nil {
				return Person{}, err
			}
			if held {
				return Person{}, badState("an owner suspended a device of %s: only an owner can add another", p.Name)
			}
		}
		if p.State != PersonActive {
			return Person{}, badState("person %s is disabled", p.Name)
		}
		return p, nil
	}
	p := Person{ID: newUUID(), Name: c.NewName, State: PersonActive, CreatedBy: actor, CreatedAt: now}
	if _, err := tx.ExecContext(ctx, `INSERT INTO persons (id, name, state, created_by, created_at) VALUES (?,?,?,?,?)`,
		p.ID, p.Name, p.State, actor, ts(now)); err != nil {
		return Person{}, err
	}
	return p, audit(ctx, tx, now, actor, "person.create", "", "", map[string]any{"person_id": p.ID, "name": p.Name})
}

// insertMemberToken gives the person's new device its own token: role member on the network,
// usable only through that device, for the longest allowed time. With ownDeviceOnly it may remove
// no other device of the person.
func (s *Service) insertMemberToken(ctx context.Context, tx *sql.Tx, actor, networkID string, who Person, device Peer, ownDeviceOnly bool, now time.Time) (Token, string, error) {
	t := Token{Name: who.Name + " on " + device.Name, Grants: map[string]authz.Role{networkID: authz.RoleMember},
		ExpiresAt: now.Add(MaxTokenDays * 24 * time.Hour), PersonID: who.ID, PeerID: device.ID, OwnDeviceOnly: ownDeviceOnly}
	return insertDeviceToken(ctx, tx, actor, networkID, t, now)
}

// insertAdminToken gives an invited administrator's device its own token: role admin on the
// network (never owner), usable only through that device.
func (s *Service) insertAdminToken(ctx context.Context, tx *sql.Tx, actor, networkID string, device Peer, notAfter, now time.Time) (Token, string, error) {
	exp := now.Add(MaxTokenDays * 24 * time.Hour)
	if !notAfter.IsZero() && exp.After(notAfter) {
		exp = notAfter
	}
	t := Token{Name: device.Name, Grants: map[string]authz.Role{networkID: authz.RoleAdmin}, ExpiresAt: exp, PeerID: device.ID}
	return insertDeviceToken(ctx, tx, actor, networkID, t, now)
}

// insertDeviceToken stores a token born with a device (t carries name, one grant on networkID,
// expiry, device and person) and returns it with its secret.
func insertDeviceToken(ctx context.Context, tx *sql.Tx, actor, networkID string, t Token, now time.Time) (Token, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, "", err
	}
	secret := TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	t.ID, t.CreatedBy, t.CreatedAt = newUUID(), actor, now
	role := t.Grants[networkID]
	person := sql.NullString{String: t.PersonID, Valid: t.PersonID != ""}
	if _, err := tx.ExecContext(ctx, `INSERT INTO api_tokens (id, name, token_hash, owner, created_by, created_at, expires_at, person_id, peer_id, own_device_only)
		VALUES (?,?,?,0,?,?,?,?,?,?)`, t.ID, t.Name, HashToken(secret), actor, ts(now), ts(t.ExpiresAt), person, t.PeerID, boolInt(t.OwnDeviceOnly)); err != nil {
		return Token{}, "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO api_token_grants (token_id, network_id, role) VALUES (?,?,?)`,
		t.ID, networkID, string(role)); err != nil {
		return Token{}, "", err
	}
	detail := map[string]any{"token_id": t.ID, "name": t.Name, "role": role, "expires_at": ts(t.ExpiresAt)}
	if t.PersonID != "" {
		detail["person_id"] = t.PersonID
	}
	if t.OwnDeviceOnly {
		detail["own_device_only"] = true
	}
	return t, secret, audit(ctx, tx, now, actor, "token.create", networkID, t.PeerID, detail)
}

// ListPersons returns the persons who own at least one device of the network.
func (s *Service) ListPersons(ctx context.Context, networkID string) ([]Person, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+personCols+` FROM persons WHERE id IN
		(SELECT person_id FROM peers WHERE network_id = ? AND person_id IS NOT NULL) ORDER BY name, id`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Person{}
	for rows.Next() {
		p, err := scanPerson(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetPerson returns one person.
func (s *Service) GetPerson(ctx context.Context, id string) (Person, error) {
	p, err := scanPerson(s.db.QueryRowContext(ctx, `SELECT `+personCols+` FROM persons WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Person{}, notFound("person %s not found", id)
	}
	return p, err
}

// PersonNetworks lists the networks where the person owns devices, for the authorisation check.
func (s *Service) PersonNetworks(ctx context.Context, id string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT network_id FROM peers WHERE person_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DisablePerson revokes, in one transaction, every token of the person and every device it owns,
// then marks it disabled. Final, like a revocation: the person can be added again as a new one.
func (s *Service) DisablePerson(ctx context.Context, actor, id string) (Person, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.GetPerson(ctx, id)
	if err != nil {
		return Person{}, err
	}
	if p.State == PersonDisabled {
		return Person{}, badState("person %s is already disabled", p.Name)
	}
	// Read the devices and their networks first: the transaction below uses its own connection.
	rows, err := s.db.QueryContext(ctx, `SELECT `+peerCols+` FROM peers WHERE person_id = ? AND state != ?`, p.ID, StateRevoked)
	if err != nil {
		return Person{}, err
	}
	var devices []Peer
	for rows.Next() {
		d, err := scanPeer(rows)
		if err != nil {
			rows.Close()
			return Person{}, err
		}
		devices = append(devices, d)
	}
	rows.Close()
	networks := map[string]Network{}
	for _, d := range devices {
		if _, ok := networks[d.NetworkID]; ok {
			continue
		}
		n, err := s.GetNetwork(ctx, d.NetworkID)
		if err != nil {
			return Person{}, err
		}
		networks[d.NetworkID] = n
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		for _, d := range devices {
			n := networks[d.NetworkID]
			if err := revokeInTx(ctx, tx, n, d, now); err != nil {
				return err
			}
			if err := audit(ctx, tx, now, actor, "peer.revoke", n.ID, d.ID, map[string]any{"from": d.State, "to": StateRevoked, "person_id": p.ID}); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE person_id = ? AND revoked_at IS NULL`, ts(now), p.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE persons SET state = ?, disabled_at = ? WHERE id = ?`, PersonDisabled, ts(now), p.ID); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "person.disable", "", "", map[string]any{"person_id": p.ID, "name": p.Name, "devices": len(devices)})
	})
	if err != nil {
		return Person{}, err
	}
	return s.GetPerson(ctx, p.ID)
}
