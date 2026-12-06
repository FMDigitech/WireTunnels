// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"net/http"
	"strings"
	"testing"
)

// T8: a person joins through an access request and gets a member token. The token reaches only
// that person's devices, only through its own device, and disabling the person ends it all.
func TestMemberSeesOnlyItsOwnDevices(t *testing.T) {
	w := newWorld(t)
	key := pub(t)
	code, out := w.call("adminA", "POST", "/v1/networks/"+w.A.ID+"/access-requests", map[string]any{"name": "Anna Mac", "public_key": key})
	if code != http.StatusCreated {
		t.Fatalf("create request: %d %v", code, out)
	}
	rid := out["access_request"].(map[string]any)["id"].(string)

	if code, _ := w.call("adminA", "POST", "/v1/access-requests/"+rid+"/confirm",
		map[string]any{"fingerprint": fp(t, key), "person_name": "Anna", "person_id": missingID}); code != http.StatusBadRequest {
		t.Fatalf("a new and an existing person at once must be refused, got %d", code)
	}
	code, out = w.call("adminA", "POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": fp(t, key), "person_name": "Anna"})
	if code != http.StatusCreated {
		t.Fatalf("confirm: %d %v\n%s", code, out, w.logs.String())
	}
	member, _ := out["member"].(map[string]any)
	if member == nil {
		t.Fatalf("no member access in %v", out)
	}
	secret := member["secret"].(string)
	personID := member["person"].(map[string]any)["id"].(string)
	device := out["peer"].(map[string]any)
	deviceID, deviceAddr := device["id"].(string), device["address"].(string)
	if device["person_id"] != personID {
		t.Fatalf("the device does not belong to the person: %v", device)
	}
	w.secrets = append(w.secrets, secret)
	as := func(method, path string, body any) (int, map[string]any) {
		return w.raw(w.A.ID, deviceAddr, secret, method, path, body)
	}

	// Its own devices only.
	code, out = as("GET", "/v1/networks/"+w.A.ID+"/peers", nil)
	if peers, _ := out["peers"].([]any); code != 200 || len(peers) != 1 || peers[0].(map[string]any)["id"] != deviceID {
		t.Fatalf("member list: %d %v", code, out)
	}
	if code, _ := as("GET", "/v1/peers/"+deviceID+"/stats", nil); code != 200 {
		t.Fatalf("own stats: %d", code)
	}
	if code, _ := as("GET", "/v1/peers/"+deviceID+"/config", nil); code != 200 {
		t.Fatalf("own config: %d", code)
	}
	code, out = as("POST", "/v1/networks/"+w.A.ID+"/peers", map[string]any{"name": "Anna phone", "public_key": pub(t)})
	phone, _ := out["peer"].(map[string]any)
	if code != http.StatusCreated || phone["person_id"] != personID {
		t.Fatalf("a member's new device must be its person's: %d %v", code, out)
	}

	// Nothing else, and other devices look missing.
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/v1/peers/" + w.pa2.ID, nil},
		{"GET", "/v1/peers/" + w.pa2.ID + "/stats", nil},
		{"POST", "/v1/peers/" + w.pa2.ID + "/suspend", nil},
		{"POST", "/v1/peers/" + w.pa2.ID + "/revoke", nil},
		{"PATCH", "/v1/peers/" + deviceID, map[string]any{"access": map[string]any{"internet": true}}},
		{"GET", "/v1/peers/" + w.pb2.ID, nil},
	} {
		if code, _ := as(c.method, c.path, c.body); code != http.StatusNotFound {
			t.Errorf("member %s %s: %d, want 404", c.method, c.path, code)
		}
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "/v1/networks/" + w.A.ID},
		{"PATCH", "/v1/networks/" + w.A.ID},
		{"GET", "/v1/networks/" + w.A.ID + "/access-requests"},
		{"GET", "/v1/networks/" + w.A.ID + "/persons"},
		{"POST", "/v1/tokens"},
		{"POST", "/v1/persons/" + personID + "/disable"},
	} {
		if code, _ := as(c.method, c.path, map[string]any{}); code == 200 || code == 201 {
			t.Errorf("member %s %s: %d, want refused", c.method, c.path, code)
		}
	}
	if code, out := as("GET", "/v1/networks", nil); code != 200 || len(out["networks"].([]any)) != 0 {
		t.Errorf("a member lists no networks: %d %v", code, out)
	}
	if code, out := as("GET", "/v1/audit", nil); code == 200 && len(out["events"].([]any)) != 0 {
		t.Errorf("a member reads no audit events: %v", out)
	}

	// The token works only through its own device.
	if code, _ := w.raw(w.A.ID, w.pa.Address, secret, "GET", "/v1/networks/"+w.A.ID+"/peers", nil); code != http.StatusUnauthorized {
		t.Fatalf("a member token from another device: %d, want 401", code)
	}

	// Administrators see the person; only an owner may disable it.
	code, out = w.call("adminA", "GET", "/v1/networks/"+w.A.ID+"/persons", nil)
	if persons, _ := out["persons"].([]any); code != 200 || len(persons) != 1 {
		t.Fatalf("persons: %d %v", code, out)
	}
	if code, _ := w.call("adminB", "POST", "/v1/persons/"+personID+"/disable", nil); code == 200 {
		t.Fatal("an admin of another network disabled the person")
	}
	if code, _ := w.call("adminA", "POST", "/v1/persons/"+personID+"/disable", nil); code != http.StatusForbidden {
		t.Fatalf("an administrator disabled the person: %d", code)
	}
	code, out = w.call("owner", "POST", "/v1/persons/"+personID+"/disable", nil)
	if code != 200 || out["person"].(map[string]any)["state"] != "disabled" {
		t.Fatalf("disable: %d %v", code, out)
	}
	// Refused twice over: the device is revoked (403 before any token check) and so is the token.
	if code, _ := as("GET", "/v1/networks/"+w.A.ID+"/peers", nil); code != http.StatusForbidden && code != http.StatusUnauthorized {
		t.Fatalf("a disabled person's token still works: %d", code)
	}
	if code, _ := w.raw(w.A.ID, w.pa.Address, secret, "GET", "/v1/networks/"+w.A.ID+"/peers", nil); code != http.StatusUnauthorized {
		t.Fatalf("the revoked member token from an active device: %d, want 401", code)
	}
	for _, id := range []string{deviceID, phone["id"].(string)} {
		_, out := w.call("adminA", "GET", "/v1/peers/"+id, nil)
		if out["peer"].(map[string]any)["state"] != "revoked" {
			t.Errorf("device %s not revoked: %v", id, out)
		}
	}
	if code, _ := w.call("owner", "POST", "/v1/persons/"+personID+"/disable", nil); code == 200 {
		t.Error("disabling twice must be refused")
	}
	for _, s := range w.secrets {
		if strings.Contains(w.logs.String(), s) {
			t.Fatal("a token secret reached the log")
		}
	}
}
