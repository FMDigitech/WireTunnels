// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

// Package auth authenticates requests to the network API and turns them into an
// authz.Identity (PROGETTO-WTD.md 5.4, threats M1 and M2).
//
// A request is accepted only if all of these hold, in this order:
//  1. its source address has not failed too often recently;
//  2. it arrived on the listener of a network and comes from the address of an active peer of
//     that network (WireGuard has already authenticated the device; a host that is not a peer
//     cannot complete a TCP handshake from a peer address, because the answer goes into the
//     tunnel);
//  3. it carries "Authorization: Bearer wtd_…" with a token that exists, is not revoked and
//     has not expired (tokens in the URL are never read);
//  4. the token is within its request rate.
//
// Tokens are never logged: failures are logged with the source address and a reason.
package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"wtd/internal/authz"
	"wtd/internal/domain"
)

// Store is what authentication reads from the domain service.
type Store interface {
	TokenByHash(ctx context.Context, hash string) (domain.Token, error)
	TouchToken(ctx context.Context, id string) error
	ActivePeerByAddress(ctx context.Context, networkID string, addr netip.Addr) (domain.Peer, error)
}

// Limits. Failures are counted per source address over FailureWindow; after MaxFailures that
// address gets 429 until the window has passed. Each token may make TokenRate requests per
// second with bursts of TokenBurst.
const (
	MaxFailures   = 10
	FailureWindow = time.Minute
	TokenRate     = 20
	TokenBurst    = 50
	touchEvery    = time.Minute
)

// Authenticator is the middleware of the network API.
type Authenticator struct {
	store Store
	log   *slog.Logger
	now   func() time.Time

	mu       sync.Mutex
	failures map[netip.Addr]*window
	buckets  map[string]*bucket
	touched  map[string]time.Time
}

// New returns an authenticator.
func New(store Store, log *slog.Logger) *Authenticator {
	return &Authenticator{store: store, log: log, now: time.Now,
		failures: map[netip.Addr]*window{}, buckets: map[string]*bucket{}, touched: map[string]time.Time{}}
}

// SetClock replaces the clock (tests).
func (a *Authenticator) SetClock(now func() time.Time) { a.now = now }

type connKey struct{}

type connInfo struct {
	networkID string
	remote    netip.Addr
}

// ConnContext returns the http.Server ConnContext for the listener of one network: it records
// which network the connection arrived on and its source address.
func ConnContext(networkID string) func(context.Context, net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		var remote netip.Addr
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
			remote = ap.Addr().Unmap()
		}
		return WithConnection(ctx, networkID, remote)
	}
}

// WithConnection records the network and source address of a connection. ConnContext uses it;
// tests use it to simulate requests from a given peer.
func WithConnection(ctx context.Context, networkID string, remote netip.Addr) context.Context {
	return context.WithValue(ctx, connKey{}, connInfo{networkID: networkID, remote: remote})
}

type httpError struct {
	code   int
	msg    string // for the caller
	reason string // for the log
}

// Middleware authenticates every request before next runs.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, herr := a.authenticate(r)
		if herr != nil {
			if herr.code == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", `Bearer realm="wtd"`)
			}
			writeError(w, herr.code, herr.msg)
			return
		}
		next.ServeHTTP(w, r.WithContext(authz.WithIdentity(r.Context(), id)))
	})
}

func (a *Authenticator) authenticate(r *http.Request) (authz.Identity, *httpError) {
	ci, ok := r.Context().Value(connKey{}).(connInfo)
	if !ok || !ci.remote.IsValid() || ci.networkID == "" {
		a.log.Error("network API request without connection information; refusing")
		return authz.Identity{}, &httpError{code: 500, msg: "internal error, see the wtd log"}
	}
	now := a.now()
	if a.blocked(ci.remote, now) {
		return authz.Identity{}, &httpError{code: http.StatusTooManyRequests, msg: "too many failed attempts from this address; wait a minute"}
	}
	fail := func(code int, msg, reason string) (authz.Identity, *httpError) {
		a.recordFailure(ci.remote, now)
		a.log.Warn("API request refused", "remote", ci.remote.String(), "network", ci.networkID, "reason", reason)
		return authz.Identity{}, &httpError{code: code, msg: msg}
	}

	peer, err := a.store.ActivePeerByAddress(r.Context(), ci.networkID, ci.remote)
	if err != nil {
		if !domain.IsKind(err, domain.KindNotFound) {
			a.log.Error("peer lookup failed", "error", err)
			return authz.Identity{}, &httpError{code: 500, msg: "internal error, see the wtd log"}
		}
		return fail(http.StatusForbidden, "this API answers only active peers of the network", "source is not an active peer of the network")
	}

	h := r.Header.Get("Authorization")
	scheme, token, found := strings.Cut(h, " ")
	if h == "" {
		return fail(http.StatusUnauthorized, "missing token: send Authorization: Bearer <token>", "no Authorization header")
	}
	if !found || !strings.EqualFold(scheme, "Bearer") || !domain.LooksLikeToken(token) {
		return fail(http.StatusUnauthorized, "invalid token", "malformed Authorization header")
	}
	// The token has 256 random bits, so looking it up by its SHA-256 leaks nothing useful
	// through timing.
	t, err := a.store.TokenByHash(r.Context(), domain.HashToken(token))
	if err != nil {
		if !domain.IsKind(err, domain.KindNotFound) {
			a.log.Error("token lookup failed", "error", err)
			return authz.Identity{}, &httpError{code: 500, msg: "internal error, see the wtd log"}
		}
		return fail(http.StatusUnauthorized, "invalid token", "unknown token")
	}
	if t.RevokedAt != nil {
		return fail(http.StatusUnauthorized, "invalid token", "revoked token "+t.ID)
	}
	if !t.Active(now) {
		return fail(http.StatusUnauthorized, "the token has expired; create a new one", "expired token "+t.ID)
	}
	if t.PeerID != "" && t.PeerID != peer.ID {
		return fail(http.StatusUnauthorized, "this token works only from the device it was made for", "token "+t.ID+" used from another peer")
	}
	if !a.allow(t.ID, now) {
		return authz.Identity{}, &httpError{code: http.StatusTooManyRequests, msg: "too many requests with this token; slow down"}
	}
	a.touch(r.Context(), t.ID, now)
	return authz.Identity{
		Actor:         fmt.Sprintf("token %s (%s) via peer %s", t.ID, t.Name, peer.ID),
		TokenID:       t.ID,
		Owner:         t.Owner,
		Grants:        t.Grants,
		PeerID:        t.PeerID,
		PersonID:      t.PersonID,
		OwnDeviceOnly: t.OwnDeviceOnly,
		ExpiresAt:     t.ExpiresAt,
	}, nil
}

// --- limits --------------------------------------------------------------------------------------

type window struct {
	start time.Time
	n     int
}

func (a *Authenticator) blocked(ip netip.Addr, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	w := a.failures[ip]
	if w == nil {
		return false
	}
	if now.Sub(w.start) >= FailureWindow {
		delete(a.failures, ip)
		return false
	}
	return w.n >= MaxFailures
}

func (a *Authenticator) recordFailure(ip netip.Addr, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.failures) > 10000 { // bounded memory: drop old windows
		for k, w := range a.failures {
			if now.Sub(w.start) >= FailureWindow {
				delete(a.failures, k)
			}
		}
	}
	w := a.failures[ip]
	if w == nil || now.Sub(w.start) >= FailureWindow {
		w = &window{start: now}
		a.failures[ip] = w
	}
	w.n++
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (a *Authenticator) allow(tokenID string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.buckets[tokenID]
	if b == nil {
		b = &bucket{tokens: TokenBurst, last: now}
		a.buckets[tokenID] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * TokenRate
	if b.tokens > TokenBurst {
		b.tokens = TokenBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (a *Authenticator) touch(ctx context.Context, tokenID string, now time.Time) {
	a.mu.Lock()
	last, ok := a.touched[tokenID]
	due := !ok || now.Sub(last) >= touchEvery
	if due {
		a.touched[tokenID] = now
	}
	a.mu.Unlock()
	if due {
		if err := a.store.TouchToken(ctx, tokenID); err != nil {
			a.log.Warn("recording token use failed", "error", err)
		}
	}
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
