// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"wtd/internal/authz"
)

// What keeps a token from going around a rule: the limits of a person who adds its own devices,
// the restrictions that follow the person, a revocation that also stops requests already open,
// and a bound on what refused requests may write.

// Limits of a member on one network. Every revocation keeps its address out of use for the
// quarantine, so without the daily one a member could use up the subnet by adding and revoking.
const (
	MaxPersonDevices          = 10
	MaxPersonEnrolmentsPerDay = 10
)

// heldByOwner reports whether an owner suspended one of the person's devices on the network.
func heldByOwner(ctx context.Context, q querier, networkID, personID string) (bool, error) {
	var count int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM peers WHERE network_id = ? AND person_id = ?
		AND state = 'suspended' AND suspended_by_owner = 1`, networkID, personID).Scan(&count)
	return count > 0, err
}

// checkPersonMayAdd is asked when a member adds a device for its own person.
func checkPersonMayAdd(ctx context.Context, q querier, networkID, personID string, now time.Time) error {
	held, err := heldByOwner(ctx, q, networkID, personID)
	if err != nil {
		return err
	}
	if held {
		return badState("an owner suspended one of your devices: you cannot add another until it is resumed")
	}
	var live, today int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state != 'revoked'), count(*) FILTER (WHERE created_at > ?)
		FROM peers WHERE network_id = ? AND person_id = ?`, ts(now.Add(-24*time.Hour)), networkID, personID).Scan(&live, &today); err != nil {
		return err
	}
	if live >= MaxPersonDevices {
		return conflict("you already have %d devices: remove one, or ask an administrator", live)
	}
	if today >= MaxPersonEnrolmentsPerDay {
		return conflict("you added %d devices in the last 24 hours: try again later, or ask an administrator", today)
	}
	return nil
}

// personRestrictions is what a new device of a person starts with: every restriction that any of
// its devices on the network has, revoked ones included. Only restrictions carry over; what was
// granted beyond the network's defaults does not.
func personRestrictions(ctx context.Context, q querier, networkID, personID string) (PeerAccess, error) {
	var internet, lan, p2p bool
	err := q.QueryRowContext(ctx, `SELECT coalesce(max(internet = 0), 0), coalesce(max(lan = 0), 0),
		coalesce(max(peer_to_peer = 0), 0) FROM peers WHERE network_id = ? AND person_id = ?`,
		networkID, personID).Scan(&internet, &lan, &p2p)
	no := func(restricted bool) *bool {
		if !restricted {
			return nil
		}
		return new(bool)
	}
	return PeerAccess{Internet: no(internet), LAN: no(lan), PeerToPeer: no(p2p)}, err
}

// checkCaller refuses a write for a token that was revoked or expired after the request was
// authenticated: a body sent late must not outlive the revocation. Requests without a token (the
// local socket, wtd itself) pass.
func (s *Service) checkCaller(ctx context.Context, tx *sql.Tx) error {
	id, ok := authz.FromContext(ctx)
	if !ok || id.TokenID == "" {
		return nil
	}
	var expires string
	var revoked sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT expires_at, revoked_at FROM api_tokens WHERE id = ?`, id.TokenID).Scan(&expires, &revoked)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err != nil || revoked.Valid || !s.now().Before(parseTS(expires)) {
		return &Error{KindUnauthorized, "the token is no longer valid"}
	}
	return nil
}

// Refused requests are recorded so administrators see them, but a caller can repeat them at
// will: in each window an actor gets one event per distinct refusal, and only so many. The rest
// reach the log only.
const (
	refusalWindow       = 10 * time.Minute
	maxRefusalsInAWhile = 20
)

type refusals struct {
	mu     sync.Mutex
	actors map[string]*refusalCount
}

type refusalCount struct {
	start time.Time
	seen  map[string]bool
}

// record reports whether this refusal still gets an event.
func (r *refusals) record(actor, what string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.actors == nil {
		r.actors = map[string]*refusalCount{}
	}
	c := r.actors[actor]
	if c == nil || now.Sub(c.start) >= refusalWindow {
		for a, old := range r.actors {
			if now.Sub(old.start) >= refusalWindow {
				delete(r.actors, a)
			}
		}
		c = &refusalCount{start: now, seen: map[string]bool{}}
		r.actors[actor] = c
	}
	if c.seen[what] || len(c.seen) >= maxRefusalsInAWhile {
		return false
	}
	c.seen[what] = true
	return true
}
