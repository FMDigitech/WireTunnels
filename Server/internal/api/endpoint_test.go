// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"net/http"
	"strings"
	"testing"
)

// The address devices use can change after setup (a private address at install, the public one
// later): new client configurations follow it; only an owner may change it.
func TestNetworkEndpointChanges(t *testing.T) {
	w := newWorld(t)
	path := "/v1/networks/" + w.A.ID
	for _, bad := range []string{"", "https://vpn.example.org", "vpn.example.org:51820", "a b"} {
		if code, _ := w.call("owner", "PATCH", path, map[string]any{"endpoint_host": bad}); code != http.StatusBadRequest {
			t.Errorf("endpoint %q: %d, want 400", bad, code)
		}
	}
	for _, who := range []string{"viewerA", "operatorA", "adminA"} {
		if code, _ := w.call(who, "PATCH", path, map[string]any{"endpoint_host": "203.0.113.7"}); code != http.StatusForbidden {
			t.Errorf("%s changed the endpoint: %d", who, code)
		}
	}
	if code, _ := w.call("adminB", "PATCH", path, map[string]any{"endpoint_host": "203.0.113.7"}); code != http.StatusNotFound {
		t.Errorf("another network's admin: %d, want 404", code)
	}
	code, out := w.call("owner", "PATCH", path, map[string]any{"endpoint_host": "203.0.113.7"})
	if code != 200 || out["network"].(map[string]any)["endpoint_host"] != "203.0.113.7" {
		t.Fatalf("change: %d %v", code, out)
	}
	_, out = w.call("adminA", "GET", "/v1/peers/"+w.pa2.ID+"/config", nil)
	if ep := out["client_config"].(map[string]any)["endpoint"].(string); !strings.HasPrefix(ep, "203.0.113.7:") {
		t.Fatalf("client config endpoint %q", ep)
	}
	code, out = w.call("owner", "PATCH", path, map[string]any{"endpoint_host": "vpn.example.org", "access": map[string]any{"peer_to_peer": true}})
	if code != 200 || out["network"].(map[string]any)["endpoint_host"] != "vpn.example.org" {
		t.Fatalf("endpoint and access together: %d %v", code, out)
	}
	_, out = w.call("owner", "GET", "/v1/audit?network_id="+w.A.ID, nil)
	found := false
	for _, e := range out["events"].([]any) {
		if e.(map[string]any)["action"] == "network.endpoint" {
			found = true
		}
	}
	if !found {
		t.Error("the change is not in the audit log")
	}
}

// The UDP port can change after setup: new client configurations carry it, a port another
// network uses is refused, and only an owner may change it.
func TestNetworkPortChanges(t *testing.T) {
	w := newWorld(t)
	path := "/v1/networks/" + w.A.ID
	for _, bad := range []int{0, -1, 65536} {
		if code, _ := w.call("owner", "PATCH", path, map[string]any{"listen_port": bad}); code != http.StatusBadRequest {
			t.Errorf("port %d: %d, want 400", bad, code)
		}
	}
	if code, _ := w.call("owner", "PATCH", path, map[string]any{"listen_port": 51821}); code != http.StatusConflict {
		t.Errorf("port of network b: %d, want 409", code)
	}
	if code, _ := w.call("adminA", "PATCH", path, map[string]any{"listen_port": 40000}); code != http.StatusForbidden {
		t.Errorf("administrator changed the port: %d", code)
	}
	if code, _ := w.call("adminB", "PATCH", path, map[string]any{"listen_port": 40000}); code != http.StatusNotFound {
		t.Errorf("another network's admin: %d, want 404", code)
	}
	code, out := w.call("owner", "PATCH", path, map[string]any{"listen_port": 40000})
	if code != 200 || out["network"].(map[string]any)["listen_port"] != float64(40000) {
		t.Fatalf("change: %d %v", code, out)
	}
	_, out = w.call("adminA", "GET", "/v1/peers/"+w.pa2.ID+"/config", nil)
	if ep := out["client_config"].(map[string]any)["endpoint"].(string); !strings.HasSuffix(ep, ":40000") {
		t.Fatalf("client config endpoint %q", ep)
	}
	_, out = w.call("owner", "GET", "/v1/audit?network_id="+w.A.ID, nil)
	found := false
	for _, e := range out["events"].([]any) {
		if e.(map[string]any)["action"] == "network.port" {
			found = true
		}
	}
	if !found {
		t.Error("the change is not in the audit log")
	}
}
