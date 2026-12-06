// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package api is the HTTP API of wtd (v1). Stage T0 only has the health endpoint.
package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// Health reports whether each part of wtd is working. It must never include sensitive detail.
type Health interface {
	// StoreOK is false after a failed integrity check.
	StoreOK() bool
	// EngineOK is false while the interfaces do not match the store (last reconciliation failed).
	EngineOK() bool
}

// HealthResponse is the body of GET /v1/health.
type HealthResponse struct {
	Status  string            `json:"status"` // "ok" or "degraded"
	Version string            `json:"version"`
	Checks  map[string]string `json:"checks"`
}

// NewHandler returns the API router.
func NewHandler(version string, h Health) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		resp := HealthResponse{Status: "ok", Version: version, Checks: map[string]string{"store": "ok", "engine": "ok"}}
		code := http.StatusOK
		if !h.StoreOK() {
			resp.Status, resp.Checks["store"] = "degraded", "failed"
			code = http.StatusServiceUnavailable
		}
		if !h.EngineOK() {
			resp.Status, resp.Checks["engine"] = "degraded", "failed"
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, resp)
	})
	return jsonErrors(mux)
}

// jsonErrors lets the router decide between 404 and 405 (with its Allow header) for requests
// that match no route, and answers them in JSON like every other error.
func jsonErrors(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		c := &statusOnly{h: http.Header{}}
		mux.ServeHTTP(c, r)
		if a := c.h.Get("Allow"); a != "" {
			w.Header().Set("Allow", a)
		}
		code := c.code
		if code == 0 {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": strings.ToLower(http.StatusText(code))})
	})
}

// statusOnly records the status and headers of the router's own error answer, dropping the body.
type statusOnly struct {
	h    http.Header
	code int
}

func (s *statusOnly) Header() http.Header         { return s.h }
func (s *statusOnly) Write(b []byte) (int, error) { return len(b), nil }
func (s *statusOnly) WriteHeader(code int)        { s.code = code }

// NewServer wraps the handler with conservative timeouts.
func NewServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
