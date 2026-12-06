// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"

	"wtd/internal/authz"
)

// TokenPrefix starts every API token, so secret scanners and people recognise one.
const TokenPrefix = "wtd_"

// Token lifetimes, in days.
const (
	DefaultTokenDays = 90
	MaxTokenDays     = 365
)

// Token is an API token as stored, without the secret.
type Token struct {
	ID         string                `json:"id"`
	Name       string                `json:"name"`
	Owner      bool                  `json:"owner"`
	Grants     map[string]authz.Role `json:"grants"`
	CreatedBy  string                `json:"created_by"`
	CreatedAt  time.Time             `json:"created_at"`
	ExpiresAt  time.Time             `json:"expires_at"`
	LastUsedAt *time.Time            `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time            `json:"revoked_at,omitempty"`
	// PersonID: a member token acts for this person only (T8).
	PersonID string `json:"person_id,omitempty"`
	// PeerID: the only device this token may be used through (member tokens).
	PeerID string `json:"peer_id,omitempty"`
	// OwnDeviceOnly: a member token that may revoke only that device, not the person's others.
	OwnDeviceOnly bool `json:"own_device_only,omitempty"`
}

// Active reports whether the token can be used at time now.
func (t Token) Active(now time.Time) bool { return t.RevokedAt == nil && now.Before(t.ExpiresAt) }

// NewToken is the input of CreateToken.
type NewToken struct {
	Name          string            `json:"name"`
	Owner         bool              `json:"owner"`
	Grants        map[string]string `json:"grants"` // network ID -> role
	ExpiresInDays int               `json:"expires_in_days"`
}

// HashToken is what the store keeps of a token.
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// LooksLikeToken checks the shape only (prefix and length), before any lookup.
func LooksLikeToken(s string) bool {
	if !strings.HasPrefix(s, TokenPrefix) || len(s) != len(TokenPrefix)+43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(s[len(TokenPrefix):])
	return err == nil
}

// CreateToken stores a new token and returns it with its secret, which is shown only now.
// notAfter, if not zero, caps the expiry: a token created with another token does not outlive
// it. The caller has already checked with authz that the scope may be granted.
func (s *Service) CreateToken(ctx context.Context, actor string, in NewToken, notAfter time.Time) (Token, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkName("token", in.Name); err != nil {
		return Token{}, "", err
	}
	days := in.ExpiresInDays
	if days == 0 {
		days = DefaultTokenDays
	}
	if days < 1 || days > MaxTokenDays {
		return Token{}, "", invalid("expires_in_days must be between 1 and %d", MaxTokenDays)
	}
	grants, err := s.parseGrants(ctx, in)
	if err != nil {
		return Token{}, "", err
	}
	now := s.now()
	exp := now.Add(time.Duration(days) * 24 * time.Hour)
	if !notAfter.IsZero() && exp.After(notAfter) {
		exp = notAfter
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, "", err
	}
	secret := TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	t := Token{ID: newUUID(), Name: in.Name, Owner: in.Owner, Grants: grants, CreatedBy: actor, CreatedAt: now, ExpiresAt: exp}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO api_tokens (id, name, token_hash, owner, created_by, created_at, expires_at)
			VALUES (?,?,?,?,?,?,?)`, t.ID, t.Name, HashToken(secret), boolInt(t.Owner), actor, ts(now), ts(exp)); err != nil {
			return err
		}
		for n, r := range grants {
			if _, err := tx.ExecContext(ctx, `INSERT INTO api_token_grants (token_id, network_id, role) VALUES (?,?,?)`,
				t.ID, n, string(r)); err != nil {
				return err
			}
		}
		return audit(ctx, tx, now, actor, "token.create", "", "", map[string]any{
			"token_id": t.ID, "name": t.Name, "owner": t.Owner, "grants": grants, "expires_at": ts(exp)})
	})
	if err != nil {
		return Token{}, "", err
	}
	return t, secret, nil
}

func (s *Service) parseGrants(ctx context.Context, in NewToken) (map[string]authz.Role, error) {
	if in.Owner && len(in.Grants) > 0 {
		return nil, invalid("an owner token reaches every network: leave grants empty")
	}
	if !in.Owner && len(in.Grants) == 0 {
		return nil, invalid("a token needs owner: true or at least one network in grants")
	}
	out := map[string]authz.Role{}
	for n, r := range in.Grants {
		role, err := authz.ParseRole(r)
		if err != nil {
			return nil, invalid("grants: %v", err)
		}
		var c int
		s.db.QueryRowContext(ctx, `SELECT count(*) FROM networks WHERE id = ?`, n).Scan(&c)
		if c == 0 {
			return nil, notFound("network %s not found", n)
		}
		out[n] = role
	}
	return out, nil
}

const tokenCols = `id, name, owner, created_by, created_at, expires_at, last_used_at, revoked_at, person_id, peer_id, own_device_only`

// TokenByHash returns the token with this hash, whatever its state; the caller checks Active.
func (s *Service) TokenByHash(ctx context.Context, hash string) (Token, error) {
	t, err := s.scanToken(ctx, s.db.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE token_hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, notFound("token not found")
	}
	return t, err
}

// GetToken returns one token.
func (s *Service) GetToken(ctx context.Context, id string) (Token, error) {
	t, err := s.scanToken(ctx, s.db.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, notFound("token %s not found", id)
	}
	return t, err
}

// ListTokens returns every token, newest first. The API filters it with authz.
func (s *Service) ListTokens(ctx context.Context) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM api_tokens ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	out := []Token{}
	for _, id := range ids {
		t, err := s.GetToken(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func (s *Service) scanToken(ctx context.Context, r scanner) (Token, error) {
	var t Token
	var owner, ownDevice int
	var created, expires string
	var used, revoked, person, peer sql.NullString
	if err := r.Scan(&t.ID, &t.Name, &owner, &t.CreatedBy, &created, &expires, &used, &revoked, &person, &peer, &ownDevice); err != nil {
		return t, err
	}
	t.PersonID, t.PeerID, t.OwnDeviceOnly = person.String, peer.String, ownDevice == 1
	t.Owner, t.CreatedAt, t.ExpiresAt = owner == 1, parseTS(created), parseTS(expires)
	if used.Valid {
		u := parseTS(used.String)
		t.LastUsedAt = &u
	}
	if revoked.Valid {
		v := parseTS(revoked.String)
		t.RevokedAt = &v
	}
	t.Grants = map[string]authz.Role{}
	rows, err := s.db.QueryContext(ctx, `SELECT network_id, role FROM api_token_grants WHERE token_id = ?`, t.ID)
	if err != nil {
		return t, err
	}
	defer rows.Close()
	for rows.Next() {
		var n, r string
		if err := rows.Scan(&n, &r); err != nil {
			return t, err
		}
		t.Grants[n] = authz.Role(r)
	}
	return t, rows.Err()
}

// RevokeToken revokes a token for good.
func (s *Service) RevokeToken(ctx context.Context, actor, id string) (Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.GetToken(ctx, id)
	if err != nil {
		return Token{}, err
	}
	if t.RevokedAt != nil {
		return Token{}, badState("the token is already revoked")
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE id = ?`, ts(now), id); err != nil {
			return err
		}
		return audit(ctx, tx, now, actor, "token.revoke", "", "", map[string]any{"token_id": id, "name": t.Name})
	})
	if err != nil {
		return Token{}, err
	}
	return s.GetToken(ctx, id)
}

// TouchToken records the last use. The API calls it at most once a minute per token, so a busy
// client does not turn every request into a write.
func (s *Service) TouchToken(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, ts(s.now()), id)
	return err
}

// SortedNetworks returns the grant keys in order (stable output for logs and tests).
func SortedNetworks(g map[string]authz.Role) []string {
	out := make([]string, 0, len(g))
	for n := range g {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
