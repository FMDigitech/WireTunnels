// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"wtd/internal/fingerprint"
	"wtd/internal/wgengine"
)

func fpOf(t *testing.T, pub string) string {
	k, err := wgengine.ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint.Of(k)
}

// wrongFP returns a well-formed fingerprint that is not the one of pub.
func wrongFP(t *testing.T, pub string) string {
	fp := fpOf(t, pub)
	c := byte('0')
	if fp[0] == '0' {
		c = '1'
	}
	return string(c) + fp[1:]
}

func TestAccessRequestConfirm(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	key := pubKey(t)
	r, err := e.svc.CreateAccessRequest(ctx, "admin", n.ID, NewAccessRequest{Name: "Anna's phone", PublicKey: key})
	if err != nil || r.State != RequestPending || !r.ExpiresAt.Equal(e.clock.Add(RequestLifetime)) {
		t.Fatalf("%+v %v", r, err)
	}
	// The request never carries the fingerprint: there is nothing for the app to copy.
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), strings.ReplaceAll(fpOf(t, key), "-", "")[:8]) || strings.Contains(string(b), fpOf(t, key)) {
		t.Fatal("fingerprint in the request")
	}
	if ps, _ := e.svc.ListPeers(ctx, n.ID); len(ps) != 0 {
		t.Fatal("peer created before confirmation")
	}
	// A malformed fingerprint is a typing error: no attempt counted.
	if _, _, _, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", n.ID, r.ID, "abc", PersonChoice{}); !IsKind(err, KindInvalid) {
		t.Fatalf("malformed: %v", err)
	}
	// One wrong fingerprint: refused, request still pending.
	got, _, _, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", n.ID, r.ID, wrongFP(t, key), PersonChoice{})
	if !IsKind(err, KindState) || got.State != RequestPending || got.Attempts != 1 || !strings.Contains(err.Error(), "2 attempts left") {
		t.Fatalf("wrong fp: %+v %v", got, err)
	}
	// The right one, typed loosely (lower case, spaces): peer created.
	typed := strings.ToLower(strings.ReplaceAll(fpOf(t, key), "-", " "))
	got, p, cfg, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", n.ID, r.ID, typed, PersonChoice{})
	if err != nil || got.State != RequestConfirmed || got.PeerID != p.ID || p.PublicKey != key || p.Name != "Anna's phone" ||
		cfg.Address != "10.66.0.2/32" || cfg.ServerPublicKey != n.ServerPublicKey {
		t.Fatalf("confirm: %+v %+v %+v %v", got, p, cfg, err)
	}
	// Once decided, it cannot be decided again, and the database enforces it too.
	if _, _, _, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", n.ID, r.ID, fpOf(t, key), PersonChoice{}); !IsKind(err, KindState) {
		t.Fatalf("second confirm: %v", err)
	}
	if _, err := e.st.DB.Exec(`UPDATE access_requests SET state = 'pending' WHERE id = ?`, r.ID); err == nil {
		t.Fatal("trigger did not protect a decided request")
	}
	// The audit links the peer to the request.
	ev, _ := e.svc.AuditLog(ctx, AuditFilter{All: true})
	var acts []string
	linked := false
	for _, x := range ev {
		acts = append(acts, x.Action+"/"+x.Outcome)
		if x.Action == "peer.create" && strings.Contains(string(x.Detail), r.ID) {
			linked = true
		}
	}
	if !linked || strings.Join(acts[:4], ",") != "access_request.confirm/ok,peer.create/ok,access_request.confirm/refused,access_request.create/ok" {
		t.Fatalf("audit %v (linked %v)", acts, linked)
	}
}

func TestAccessRequestRejectedAfterWrongAttempts(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	key := pubKey(t)
	r, _ := e.svc.CreateAccessRequest(ctx, "admin", n.ID, NewAccessRequest{Name: "x", PublicKey: key})
	for i := 1; i <= MaxFingerprintAttempts; i++ {
		got, _, _, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", n.ID, r.ID, wrongFP(t, key), PersonChoice{})
		if !IsKind(err, KindState) || got.Attempts != i {
			t.Fatalf("attempt %d: %+v %v", i, got, err)
		}
		if i == MaxFingerprintAttempts && (got.State != RequestRejected || !strings.Contains(err.Error(), "now rejected")) {
			t.Fatalf("last attempt: %+v %v", got, err)
		}
	}
	// Even the right fingerprint is useless now.
	if _, _, _, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", n.ID, r.ID, fpOf(t, key), PersonChoice{}); !IsKind(err, KindState) {
		t.Fatalf("after rejection: %v", err)
	}
	if ps, _ := e.svc.ListPeers(ctx, n.ID); len(ps) != 0 {
		t.Fatal("peer created from a rejected request")
	}
	// The same key can come back with a new request.
	if _, err := e.svc.CreateAccessRequest(ctx, "admin", n.ID, NewAccessRequest{Name: "x", PublicKey: key}); err != nil {
		t.Fatal(err)
	}
}

func TestAccessRequestKeyChecks(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	m := e.network(t, "office", "10.67.0.0/24", 51821)
	used := pubKey(t)
	e.svc.AddPeer(ctx, "admin", n.ID, NewPeer{Name: "laptop", PublicKey: used})
	cases := []struct {
		net  string
		in   NewAccessRequest
		kind Kind
	}{
		{n.ID, NewAccessRequest{Name: "x", PublicKey: used}, KindConflict},             // a live peer has it
		{m.ID, NewAccessRequest{Name: "x", PublicKey: used}, KindConflict},             // in any network
		{n.ID, NewAccessRequest{Name: "x", PublicKey: n.ServerPublicKey}, KindInvalid}, // a server key
		{n.ID, NewAccessRequest{Name: "x", PublicKey: "nope"}, KindInvalid},
		{n.ID, NewAccessRequest{Name: "", PublicKey: pubKey(t)}, KindInvalid},
		{"00000000-0000-4000-8000-000000000000", NewAccessRequest{Name: "x", PublicKey: pubKey(t)}, KindNotFound},
	}
	for _, c := range cases {
		if _, err := e.svc.CreateAccessRequest(ctx, "admin", c.net, c.in); !IsKind(err, c.kind) {
			t.Errorf("%+v: %v, want kind %d", c.in, err, c.kind)
		}
	}
	// Two pending requests for one key: the second is refused, even in another network.
	k := pubKey(t)
	r, _ := e.svc.CreateAccessRequest(ctx, "admin", n.ID, NewAccessRequest{Name: "x", PublicKey: k})
	if _, err := e.svc.CreateAccessRequest(ctx, "admin", m.ID, NewAccessRequest{Name: "x", PublicKey: k}); !IsKind(err, KindConflict) {
		t.Fatalf("second pending request: %v", err)
	}
	// The key is taken by a peer after the request was made: confirmation fails, nothing changes.
	e.svc.AddPeer(ctx, "admin", n.ID, NewPeer{Name: "other", PublicKey: k})
	got, _, _, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", n.ID, r.ID, fpOf(t, k), PersonChoice{})
	if !IsKind(err, KindConflict) {
		t.Fatalf("confirm with a key now in use: %v", err)
	}
	if got, _ = e.svc.GetAccessRequest(ctx, r.ID); got.State != RequestPending {
		t.Fatalf("request changed: %+v", got)
	}
	// Another network cannot see or decide it.
	if _, _, _, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", m.ID, r.ID, fpOf(t, k), PersonChoice{}); !IsKind(err, KindNotFound) {
		t.Fatalf("confirm through another network: %v", err)
	}
	if _, err := e.svc.RejectAccessRequest(ctx, "admin", m.ID, r.ID); !IsKind(err, KindNotFound) {
		t.Fatalf("reject through another network: %v", err)
	}
	if got, err := e.svc.RejectAccessRequest(ctx, "admin", n.ID, r.ID); err != nil || got.State != RequestRejected || got.DecidedBy != "admin" {
		t.Fatalf("reject: %+v %v", got, err)
	}
}

func TestAccessRequestExpires(t *testing.T) {
	e := newEnv(t)
	n := e.network(t, "home", "10.66.0.0/24", 51820)
	key := pubKey(t)
	r, _ := e.svc.CreateAccessRequest(ctx, "admin", n.ID, NewAccessRequest{Name: "x", PublicKey: key})
	e.clock = e.clock.Add(RequestLifetime + time.Second)
	if _, _, _, _, err := e.svc.ConfirmAccessRequest(ctx, "admin", n.ID, r.ID, fpOf(t, key), PersonChoice{}); !IsKind(err, KindState) ||
		!strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired request: %v", err)
	}
	ls, _ := e.svc.ListAccessRequests(ctx, n.ID)
	if len(ls) != 1 || ls[0].State != RequestExpired || ls[0].DecidedAt == nil {
		t.Fatalf("list: %+v", ls)
	}
	// An expired request frees the key for a new one.
	if _, err := e.svc.CreateAccessRequest(ctx, "admin", n.ID, NewAccessRequest{Name: "x", PublicKey: key}); err != nil {
		t.Fatal(err)
	}
}
