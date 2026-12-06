// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package api

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"wtd/internal/auth"
	"wtd/internal/domain"
)

// NetListeners serves the management API on the server address of every network whose
// interface is up, never on a public address (PROGETTO-WTD.md 5.1). The reconciler calls
// Ensure after each pass, so a new network gets its listener as soon as its interface exists.
type NetListeners struct {
	port    int
	handler http.Handler // already wrapped by auth.Middleware
	log     *slog.Logger

	mu     sync.Mutex
	closed bool
	open   map[string]*netListener // by network ID
}

type netListener struct {
	addr string
	srv  *http.Server
}

// NewNetListeners returns a manager for listeners on port (0 disables the network API).
func NewNetListeners(port int, handler http.Handler, log *slog.Logger) *NetListeners {
	return &NetListeners{port: port, handler: handler, log: log, open: map[string]*netListener{}}
}

// Ensure opens a listener for each network in up and closes the others. A listener that cannot
// open yet is retried on the next pass.
func (l *NetListeners) Ensure(up []domain.Network) {
	if l.port == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	want := map[string]string{}
	for _, n := range up {
		want[n.ID] = net.JoinHostPort(n.ServerAddress, strconv.Itoa(l.port))
	}
	for id, nl := range l.open {
		if want[id] != nl.addr {
			nl.srv.Close()
			delete(l.open, id)
			l.log.Info("network API stopped", "network", id, "addr", nl.addr)
		}
	}
	for id, addr := range want {
		if _, ok := l.open[id]; ok {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			l.log.Warn("network API cannot listen yet; retrying on the next pass", "network", id, "addr", addr, "error", err)
			continue
		}
		srv := NewServer(l.handler)
		srv.ConnContext = auth.ConnContext(id)
		srv.ErrorLog = slog.NewLogLogger(l.log.Handler(), slog.LevelWarn)
		l.open[id] = &netListener{addr: addr, srv: srv}
		go func() {
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				l.log.Error("network API stopped", "network", id, "error", err)
			}
		}()
		l.log.Info("network API listening", "network", id, "addr", addr)
	}
}

// Addrs returns the open listener addresses by network ID (tests, logs).
func (l *NetListeners) Addrs() map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]string{}
	for id, nl := range l.open {
		out[id] = nl.addr
	}
	return out
}

// Shutdown stops every listener and waits for running requests.
func (l *NetListeners) Shutdown(ctx context.Context) {
	l.mu.Lock()
	l.closed = true
	open := l.open
	l.open = map[string]*netListener{}
	l.mu.Unlock()
	var wg sync.WaitGroup
	for _, nl := range open {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			nl.srv.Shutdown(sctx)
		}()
	}
	wg.Wait()
}
