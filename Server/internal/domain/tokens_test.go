// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wtd/internal/authz"
)

func TestTokenLifecycle(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	tok, secret, err := e.svc.CreateToken(ctx, "test", NewToken{Name: "Laptop", Grants: map[string]string{n.ID: "operator"}}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !LooksLikeToken(secret) || len(secret) != 47 {
		t.Fatalf("token shape %q", secret)
	}
	if want := e.clock.Add(DefaultTokenDays * 24 * time.Hour); !tok.ExpiresAt.Equal(want) {
		t.Fatalf("expiry %v, want %v", tok.ExpiresAt, want)
	}
	got, err := e.svc.TokenByHash(ctx, HashToken(secret))
	if err != nil || got.ID != tok.ID || got.Grants[n.ID] != authz.RoleOperator || got.Owner || !got.Active(e.clock) {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	// The secret is nowhere in the store, only its hash.
	var count int
	e.st.DB.QueryRow(`SELECT count(*) FROM api_tokens WHERE token_hash = ? OR name LIKE ?`, secret, "%"+secret[4:]+"%").Scan(&count)
	if count != 0 {
		t.Fatal("secret stored in clear")
	}
	ev, _ := e.svc.AuditLog(ctx, AuditFilter{All: true})
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), secret[4:]) || strings.Contains(string(b), HashToken(secret)) {
		t.Fatal("secret or hash in the audit log")
	}
	if !got.Active(e.clock) || got.Active(tok.ExpiresAt) {
		t.Fatal("expiry not honoured by Active")
	}
	if _, err := e.svc.RevokeToken(ctx, "test", tok.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = e.svc.TokenByHash(ctx, HashToken(secret))
	if got.Active(e.clock) {
		t.Fatal("revoked token still active")
	}
	if _, err := e.svc.RevokeToken(ctx, "test", tok.ID); !IsKind(err, KindState) {
		t.Fatalf("second revoke: %v", err)
	}
	if _, err := e.st.DB.Exec(`UPDATE api_tokens SET revoked_at = NULL WHERE id = ?`, tok.ID); err == nil {
		t.Fatal("the database let a revoked token come back")
	}
	if _, err := e.st.DB.Exec(`UPDATE api_token_grants SET role = 'admin' WHERE token_id = ?`, tok.ID); err == nil {
		t.Fatal("the database let a grant change")
	}
}

func TestTokenValidation(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	cases := []struct {
		in   NewToken
		kind Kind
	}{
		{NewToken{Name: "x"}, KindInvalid},
		{NewToken{Name: "x", Owner: true, Grants: map[string]string{n.ID: "admin"}}, KindInvalid},
		{NewToken{Name: "x", Grants: map[string]string{n.ID: "root"}}, KindInvalid},
		{NewToken{Name: "x", Grants: map[string]string{"00000000-0000-4000-8000-000000000000": "admin"}}, KindNotFound},
		{NewToken{Name: "", Owner: true}, KindInvalid},
		{NewToken{Name: "x", Owner: true, ExpiresInDays: MaxTokenDays + 1}, KindInvalid},
		{NewToken{Name: "x", Owner: true, ExpiresInDays: -1}, KindInvalid},
	}
	for _, c := range cases {
		if _, _, err := e.svc.CreateToken(ctx, "test", c.in, time.Time{}); !IsKind(err, c.kind) {
			t.Errorf("%+v: got %v, want kind %d", c.in, err, c.kind)
		}
	}
	// A token made by another token does not outlive it.
	cap := e.clock.Add(48 * time.Hour)
	tok, _, err := e.svc.CreateToken(ctx, "test", NewToken{Name: "x", Owner: true, ExpiresInDays: 30}, cap)
	if err != nil || !tok.ExpiresAt.Equal(cap) {
		t.Fatalf("cap: %v %v", tok.ExpiresAt, err)
	}
	for _, bad := range []string{"", "wtd_", "wtd_short", "xyz_" + strings.Repeat("a", 43), "wtd_" + strings.Repeat("!", 43)} {
		if LooksLikeToken(bad) {
			t.Errorf("LooksLikeToken(%q)", bad)
		}
	}
}

// Peer queries after an authorisation decision carry the network: a peer of another network is
// not found even with its real ID.
func TestPeerQueriesAreScopedToTheNetwork(t *testing.T) {
	e := newEnv(t)
	a := e.network(t, "a", "10.66.0.0/24", 51820)
	b := e.network(t, "b", "10.67.0.0/24", 51821)
	pb, _, _ := e.svc.AddPeer(ctx, "test", b.ID, NewPeer{Name: "pb", PublicKey: pubKey(t)})
	if _, err := e.svc.PeerInNetwork(ctx, a.ID, pb.ID); !IsKind(err, KindNotFound) {
		t.Fatalf("PeerInNetwork across networks: %v", err)
	}
	if _, err := e.svc.ChangePeerState(ctx, "test", a.ID, pb.ID, ActionRevoke, true); !IsKind(err, KindNotFound) {
		t.Fatalf("revoke across networks: %v", err)
	}
	if p, _ := e.svc.GetPeer(ctx, pb.ID); p.State != StateActive {
		t.Fatal("peer of b changed through a")
	}
	if p, err := e.svc.ActivePeerByAddress(ctx, b.ID, mustAddr(pb.Address)); err != nil || p.ID != pb.ID {
		t.Fatalf("ActivePeerByAddress: %v", err)
	}
	if _, err := e.svc.ActivePeerByAddress(ctx, a.ID, mustAddr(pb.Address)); err == nil {
		t.Fatal("address of b found in a")
	}
	e.svc.ChangePeerState(ctx, "test", b.ID, pb.ID, ActionSuspend, true)
	if _, err := e.svc.ActivePeerByAddress(ctx, b.ID, mustAddr(pb.Address)); err == nil {
		t.Fatal("suspended peer returned as active")
	}

	// Audit filter: only the listed networks; events without a network need All.
	e.svc.CreateToken(ctx, "test", NewToken{Name: "t", Owner: true}, time.Time{})
	e.svc.AuditRefused(ctx, "token x", "peer.revoke", a.ID, "")
	evA, _ := e.svc.AuditLog(ctx, AuditFilter{Networks: []string{a.ID}})
	for _, ev := range evA {
		if ev.NetworkID != a.ID {
			t.Fatalf("event of another network: %+v", ev)
		}
	}
	if len(evA) != 2 || evA[0].Outcome != "refused" {
		t.Fatalf("events of a: %+v", evA)
	}
	if ev, _ := e.svc.AuditLog(ctx, AuditFilter{}); len(ev) != 0 {
		t.Fatalf("empty filter returned %d events", len(ev))
	}
	all, _ := e.svc.AuditLog(ctx, AuditFilter{All: true})
	found := false
	for _, ev := range all {
		found = found || ev.Action == "token.create"
	}
	if !found {
		t.Fatal("token events missing from the full log")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
