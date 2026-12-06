// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package auth

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wtd/internal/authz"
	"wtd/internal/domain"
)

type fakeStore struct {
	tokens  map[string]domain.Token // by hash
	peers   map[string]netip.Addr   // network -> the one active peer address
	touches int
}

func (f *fakeStore) TokenByHash(_ context.Context, h string) (domain.Token, error) {
	if t, ok := f.tokens[h]; ok {
		return t, nil
	}
	return domain.Token{}, &domain.Error{Kind: domain.KindNotFound, Msg: "token not found"}
}

func (f *fakeStore) TouchToken(context.Context, string) error { f.touches++; return nil }

func (f *fakeStore) ActivePeerByAddress(_ context.Context, n string, a netip.Addr) (domain.Peer, error) {
	if f.peers[n] == a {
		return domain.Peer{ID: "peer-" + n, NetworkID: n, Address: a.String()}, nil
	}
	return domain.Peer{}, &domain.Error{Kind: domain.KindNotFound, Msg: "no"}
}

const (
	good    = "wtd_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	revoked = "wtd_" + "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	expired = "wtd_" + "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
)

var (
	now      = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	peerA    = netip.MustParseAddr("10.66.0.2")
	stranger = netip.MustParseAddr("10.66.0.99")
)

func setup(t *testing.T) (*Authenticator, *fakeStore, *bytes.Buffer, *time.Time) {
	t.Helper()
	past := now.Add(-time.Hour)
	f := &fakeStore{
		tokens: map[string]domain.Token{
			domain.HashToken(good):    {ID: "t-good", Name: "Laptop", Grants: map[string]authz.Role{"A": authz.RoleAdmin}, ExpiresAt: now.Add(24 * time.Hour)},
			domain.HashToken(revoked): {ID: "t-rev", Owner: true, ExpiresAt: now.Add(24 * time.Hour), RevokedAt: &past},
			domain.HashToken(expired): {ID: "t-exp", Owner: true, ExpiresAt: now.Add(-time.Second)},
		},
		peers: map[string]netip.Addr{"A": peerA},
	}
	var logs bytes.Buffer
	a := New(f, slog.New(slog.NewTextHandler(&logs, nil)))
	clock := now
	a.SetClock(func() time.Time { return clock })
	return a, f, &logs, &clock
}

// do sends one request as if it came from src on the listener of network net.
func do(a *Authenticator, net string, src netip.Addr, header string, url string) (*httptest.ResponseRecorder, authz.Identity) {
	var got authz.Identity
	h := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = authz.FromContext(r.Context())
		w.WriteHeader(204)
	}))
	if url == "" {
		url = "/v1/networks"
	}
	r := httptest.NewRequest("GET", url, nil)
	if header != "" {
		r.Header.Set("Authorization", header)
	}
	if net != "" {
		r = r.WithContext(WithConnection(r.Context(), net, src))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w, got
}

func TestAuthenticate(t *testing.T) {
	a, f, logs, _ := setup(t)
	w, id := do(a, "A", peerA, "Bearer "+good, "")
	if w.Code != 204 || id.TokenID != "t-good" || id.Owner || id.Grants["A"] != authz.RoleAdmin ||
		id.Actor != "token t-good (Laptop) via peer peer-A" || !id.ExpiresAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("good token: %d %+v", w.Code, id)
	}
	// "bearer" in lower case is fine (RFC 6750 schemes are case-insensitive).
	if w, _ := do(a, "A", peerA, "bearer "+good, ""); w.Code != 204 {
		t.Fatalf("lower-case scheme: %d", w.Code)
	}

	cases := []struct {
		name, net string
		src       netip.Addr
		header    string
		url       string
		code      int
	}{
		{"no connection info", "", peerA, "Bearer " + good, "", 500},
		{"not a peer", "A", stranger, "Bearer " + good, "", 403},
		{"peer of another network", "B", peerA, "Bearer " + good, "", 403},
		{"no header", "A", peerA, "", "", 401},
		{"token in the URL only", "A", peerA, "", "/v1/networks?token=" + good + "&access_token=" + good, 401},
		{"basic scheme", "A", peerA, "Basic " + good, "", 401},
		{"no scheme", "A", peerA, good, "", 401},
		{"wrong shape", "A", peerA, "Bearer wtd_short", "", 401},
		{"unknown", "A", peerA, "Bearer wtd_" + strings.Repeat("D", 43), "", 401},
		{"revoked", "A", peerA, "Bearer " + revoked, "", 401},
		{"expired", "A", peerA, "Bearer " + expired, "", 401},
	}
	for _, c := range cases {
		a, _, _, _ := setup(t) // fresh limits for each case
		w, _ := do(a, c.net, c.src, c.header, c.url)
		if w.Code != c.code {
			t.Errorf("%s: %d, want %d (%s)", c.name, w.Code, c.code, w.Body)
		}
		if c.code == 401 && w.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no WWW-Authenticate", c.name)
		}
		if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || !strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("%s: body %q", c.name, w.Body)
		}
	}
	// Tokens never reach the log, whatever happened.
	for _, s := range []string{good[4:], revoked[4:], expired[4:]} {
		if strings.Contains(logs.String(), s) {
			t.Fatal("token in the log")
		}
	}
	_ = f
}

func TestFailuresAreLimitedPerAddress(t *testing.T) {
	a, _, _, clock := setup(t)
	for i := 0; i < MaxFailures; i++ {
		if w, _ := do(a, "A", peerA, "Bearer wtd_"+strings.Repeat("E", 43), ""); w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	// Blocked now, even with the right token.
	if w, _ := do(a, "A", peerA, "Bearer "+good, ""); w.Code != 429 {
		t.Fatalf("after %d failures: %d", MaxFailures, w.Code)
	}
	// Another address is not affected (its own failure budget).
	if w, _ := do(a, "A", stranger, "Bearer "+good, ""); w.Code != 403 {
		t.Fatalf("other address: %d", w.Code)
	}
	*clock = clock.Add(FailureWindow)
	if w, _ := do(a, "A", peerA, "Bearer "+good, ""); w.Code != 204 {
		t.Fatalf("after the window: %d", w.Code)
	}
}

func TestTokenRateAndTouch(t *testing.T) {
	a, f, _, clock := setup(t)
	ok := 0
	for i := 0; i < TokenBurst+10; i++ {
		if w, _ := do(a, "A", peerA, "Bearer "+good, ""); w.Code == 204 {
			ok++
		} else if w.Code != 429 {
			t.Fatalf("unexpected %d", w.Code)
		}
	}
	if ok != TokenBurst {
		t.Fatalf("%d requests passed, want the burst of %d", ok, TokenBurst)
	}
	if f.touches != 1 {
		t.Fatalf("last use written %d times in one minute", f.touches)
	}
	*clock = clock.Add(time.Second)
	if w, _ := do(a, "A", peerA, "Bearer "+good, ""); w.Code != 204 {
		t.Fatalf("after refill: %d", w.Code)
	}
	*clock = clock.Add(touchEvery)
	do(a, "A", peerA, "Bearer "+good, "")
	if f.touches != 2 {
		t.Fatalf("touches %d after a minute", f.touches)
	}
}
