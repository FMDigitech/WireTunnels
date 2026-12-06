// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"wtd/internal/fingerprint"
	"wtd/internal/wgengine"
)

// Access requests (PROGETTO-WTD.md 6.4, threat M25). A device generates its keys and sends its
// public key to the administrator through any channel, which may be tampered with. The
// administrator registers the request; the peer is created only when the administrator types
// the fingerprint the requester reads aloud from its own device, and it matches the stored key.
//
// wtd never returns the fingerprint of a pending request: the app has nothing to fill the field
// with, so the comparison happens between two people. After MaxFingerprintAttempts wrong
// fingerprints the request is rejected, because a mismatch usually means the key was replaced.

// Access request states.
const (
	RequestPending   = "pending"
	RequestConfirmed = "confirmed"
	RequestRejected  = "rejected"
	RequestExpired   = "expired"
)

// Limits.
const (
	RequestLifetime        = 72 * time.Hour
	MaxFingerprintAttempts = 3
)

// AccessRequest as stored.
type AccessRequest struct {
	ID        string     `json:"id"`
	NetworkID string     `json:"network_id"`
	Name      string     `json:"name"`
	PublicKey string     `json:"public_key"`
	Note      string     `json:"note"`
	State     string     `json:"state"`
	Attempts  int        `json:"attempts"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	PeerID    string     `json:"peer_id,omitempty"`
}

// NewAccessRequest is the input of CreateAccessRequest: what the device sent.
type NewAccessRequest struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Note      string `json:"note"`
}

// CreateAccessRequest registers a request in a network. The key is checked now (and again at
// confirmation): not a server key, not used by a live peer, not in another pending request.
func (s *Service) CreateAccessRequest(ctx context.Context, actor, networkID string, in NewAccessRequest) (AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkName("device", in.Name); err != nil {
		return AccessRequest{}, err
	}
	if len(in.Note) > 500 {
		return AccessRequest{}, invalid("note must be at most 500 characters")
	}
	key, err := wgengine.ParsePublicKey(in.PublicKey)
	if err != nil {
		return AccessRequest{}, invalid("public_key: %v", err)
	}
	n, err := s.GetNetwork(ctx, networkID)
	if err != nil {
		return AccessRequest{}, err
	}
	if err := s.expireRequests(ctx); err != nil {
		return AccessRequest{}, err
	}
	now := s.now()
	r := AccessRequest{ID: newUUID(), NetworkID: n.ID, Name: in.Name, PublicKey: key.String(), Note: in.Note,
		State: RequestPending, CreatedBy: actor, CreatedAt: now, ExpiresAt: now.Add(RequestLifetime)}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if err := checkKeyFree(ctx, tx, key); err != nil {
			return err
		}
		var c int
		tx.QueryRowContext(ctx, `SELECT count(*) FROM access_requests WHERE public_key = ? AND state = 'pending'`, key.String()).Scan(&c)
		if c > 0 {
			return conflict("there is already a pending request with this public key")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_requests (id, network_id, name, public_key, note, state,
			created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)`,
			r.ID, r.NetworkID, r.Name, r.PublicKey, r.Note, r.State, actor, ts(now), ts(r.ExpiresAt)); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "access_request.create", n.ID, "", map[string]any{"request_id": r.ID, "name": r.Name})
	})
	if err != nil {
		return AccessRequest{}, err
	}
	return r, nil
}

// expireRequests marks pending requests past their expiry as expired.
func (s *Service) expireRequests(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE access_requests SET state = 'expired', decided_at = expires_at, decided_by = 'wtd'
		WHERE state = 'pending' AND expires_at <= ?`, ts(s.now()))
	return err
}

const requestCols = `id, network_id, name, public_key, note, state, attempts, created_by, created_at, expires_at,
	decided_by, decided_at, peer_id`

func scanRequest(r scanner) (AccessRequest, error) {
	var a AccessRequest
	var created, expires string
	var by, at, peer sql.NullString
	err := r.Scan(&a.ID, &a.NetworkID, &a.Name, &a.PublicKey, &a.Note, &a.State, &a.Attempts, &a.CreatedBy,
		&created, &expires, &by, &at, &peer)
	if err != nil {
		return a, err
	}
	a.CreatedAt, a.ExpiresAt, a.DecidedBy, a.PeerID = parseTS(created), parseTS(expires), by.String, peer.String
	if at.Valid {
		t := parseTS(at.String)
		a.DecidedAt = &t
	}
	return a, nil
}

// GetAccessRequest returns one request, whatever its network; the API then asks authz.
func (s *Service) GetAccessRequest(ctx context.Context, id string) (AccessRequest, error) {
	if err := s.expireRequests(ctx); err != nil {
		return AccessRequest{}, err
	}
	r, err := scanRequest(s.db.QueryRowContext(ctx, `SELECT `+requestCols+` FROM access_requests WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AccessRequest{}, notFound("access request %s not found", id)
	}
	return r, err
}

// ListAccessRequests returns the requests of a network, newest first.
func (s *Service) ListAccessRequests(ctx context.Context, networkID string) ([]AccessRequest, error) {
	if _, err := s.GetNetwork(ctx, networkID); err != nil {
		return nil, err
	}
	if err := s.expireRequests(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+requestCols+` FROM access_requests WHERE network_id = ?
		ORDER BY created_at DESC, id`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessRequest{}
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func mismatchMsg(left int) string {
	if left == 0 {
		return "the fingerprint does not match, and the request is now rejected: the key may have been replaced on the way. Ask the device for a new request through another channel"
	}
	return fmt.Sprintf("the fingerprint does not match the key in this request: check it again with the person who sent it (%d attempts left)", left)
}

// ConfirmAccessRequest creates the peer if typed is the fingerprint of the request's key. The
// request, the peer and the audit events are written in one transaction. A wrong fingerprint
// counts an attempt; the last one rejects the request.
func (s *Service) ConfirmAccessRequest(ctx context.Context, actor, networkID, id, typed string, person PersonChoice) (AccessRequest, Peer, ClientConfig, Issued, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, n, key, err := s.pendingRequest(ctx, networkID, id)
	if err != nil {
		return r, Peer{}, ClientConfig{}, Issued{}, err
	}
	ok, ferr := fingerprint.Matches(key, typed)
	if ferr != nil {
		// Malformed input is a typing error, not evidence of tampering: no attempt counted.
		return r, Peer{}, ClientConfig{}, Issued{}, invalid("fingerprint: %v", ferr)
	}
	now := s.now()
	if !ok {
		left := MaxFingerprintAttempts - r.Attempts - 1
		err := s.tx(ctx, func(tx *sql.Tx) error {
			if left <= 0 {
				if _, err := tx.ExecContext(ctx, `UPDATE access_requests SET attempts = attempts + 1, state = 'rejected',
					decided_by = ?, decided_at = ? WHERE id = ?`, "wtd (fingerprint mismatch)", ts(now), r.ID); err != nil {
					return err
				}
			} else if _, err := tx.ExecContext(ctx, `UPDATE access_requests SET attempts = attempts + 1 WHERE id = ?`, r.ID); err != nil {
				return err
			}
			return auditOutcome(ctx, tx, now, actor, "access_request.confirm", n.ID, "", "refused",
				map[string]any{"request_id": r.ID, "reason": "fingerprint mismatch", "attempts_left": max(left, 0)})
		})
		if err != nil {
			return r, Peer{}, ClientConfig{}, Issued{}, err
		}
		r, _ = s.requestInNetwork(ctx, n.ID, r.ID)
		return r, Peer{}, ClientConfig{}, Issued{}, badState("%s", mismatchMsg(max(left, 0)))
	}
	if err := person.check(); err != nil {
		return r, Peer{}, ClientConfig{}, Issued{}, err
	}
	var p Peer
	var issued Issued
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		var who Person
		if person.wanted() {
			if who, err = s.choosePerson(ctx, tx, actor, n.ID, person, now); err != nil {
				return err
			}
		}
		p, err = s.insertPeer(ctx, tx, actor, n, r.Name, key, r.Note, who.ID,
			person.ByOwner && !person.Admin && who.ID == "", map[string]any{"request_id": r.ID})
		if err != nil {
			return err
		}
		if who.ID == "" {
			manager := person.ManagedBy
			if person.Admin {
				manager = p.ID
			}
			if err := setManager(ctx, tx, &p, manager); err != nil {
				return err
			}
		}
		if who.ID != "" {
			// Adding a device to an existing person does not give whoever does it the person's
			// right to remove its devices.
			t, secret, err := s.insertMemberToken(ctx, tx, actor, n.ID, who, p, person.ID != "" && !person.ByOwner, now)
			if err != nil {
				return err
			}
			issued.Member = &MemberAccess{Person: who, Token: t, Secret: secret}
		}
		if person.Admin {
			t, secret, err := s.insertAdminToken(ctx, tx, actor, n.ID, p, person.AdminNotAfter, now)
			if err != nil {
				return err
			}
			issued.Admin = &AdminAccess{Token: t, Secret: secret}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE access_requests SET state = 'confirmed', decided_by = ?, decided_at = ?,
			peer_id = ? WHERE id = ?`, actor, ts(now), p.ID, r.ID); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "access_request.confirm", n.ID, p.ID, map[string]any{"request_id": r.ID})
	})
	if err != nil {
		return r, Peer{}, ClientConfig{}, Issued{}, err
	}
	r, err = s.requestInNetwork(ctx, n.ID, r.ID)
	return r, p, clientConfig(n, p), issued, err
}

// RejectAccessRequest closes a pending request without creating a peer.
func (s *Service) RejectAccessRequest(ctx context.Context, actor, networkID, id string) (AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, n, _, err := s.pendingRequest(ctx, networkID, id)
	if err != nil {
		return r, err
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE access_requests SET state = 'rejected', decided_by = ?, decided_at = ?
			WHERE id = ?`, actor, ts(now), r.ID); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "access_request.reject", n.ID, "", map[string]any{"request_id": r.ID})
	})
	if err != nil {
		return r, err
	}
	return s.requestInNetwork(ctx, n.ID, r.ID)
}

func (s *Service) requestInNetwork(ctx context.Context, networkID, id string) (AccessRequest, error) {
	r, err := scanRequest(s.db.QueryRowContext(ctx, `SELECT `+requestCols+` FROM access_requests WHERE id = ? AND network_id = ?`, id, networkID))
	if errors.Is(err, sql.ErrNoRows) {
		return AccessRequest{}, notFound("access request %s not found", id)
	}
	return r, err
}

// pendingRequest loads a request of networkID that can still be decided.
func (s *Service) pendingRequest(ctx context.Context, networkID, id string) (AccessRequest, Network, wgengine.PublicKey, error) {
	if err := s.expireRequests(ctx); err != nil {
		return AccessRequest{}, Network{}, wgengine.PublicKey{}, err
	}
	r, err := s.requestInNetwork(ctx, networkID, id)
	if err != nil {
		return r, Network{}, wgengine.PublicKey{}, err
	}
	if r.State != RequestPending {
		return r, Network{}, wgengine.PublicKey{}, badState("the request is %s; ask the device for a new one", r.State)
	}
	n, err := s.GetNetwork(ctx, networkID)
	if err != nil {
		return r, n, wgengine.PublicKey{}, err
	}
	key, err := wgengine.ParsePublicKey(r.PublicKey)
	if err != nil {
		return r, n, key, err
	}
	return r, n, key, nil
}
