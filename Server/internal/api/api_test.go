// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeHealth bool

func (f fakeHealth) StoreOK() bool  { return bool(f) }
func (f fakeHealth) EngineOK() bool { return true }

func TestHealth(t *testing.T) {
	for _, c := range []struct {
		ok     bool
		code   int
		status string
	}{{true, 200, "ok"}, {false, 503, "degraded"}} {
		rec := httptest.NewRecorder()
		NewHandler("1.2.3", fakeHealth(c.ok)).ServeHTTP(rec, httptest.NewRequest("GET", "/v1/health", nil))
		var h HealthResponse
		json.Unmarshal(rec.Body.Bytes(), &h)
		if rec.Code != c.code || h.Status != c.status || h.Version != "1.2.3" {
			t.Fatalf("store ok=%v: %d %+v", c.ok, rec.Code, h)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing Cache-Control: no-store")
		}
	}
	rec := httptest.NewRecorder()
	NewHandler("x", fakeHealth(true)).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/health", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/health: %d", rec.Code)
	}
}
