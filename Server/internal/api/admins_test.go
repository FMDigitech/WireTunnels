// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"net/http"
	"testing"
	"time"
)

// joinAs registers a request on network A and returns its ID and public key.
func joinAs(t *testing.T, w *world, name string) (string, string) {
	t.Helper()
	key := pub(t)
	code, out := w.call("adminA", "POST", "/v1/networks/"+w.A.ID+"/access-requests", map[string]any{"name": name, "public_key": key})
	if code != http.StatusCreated {
		t.Fatalf("create request: %d %v", code, out)
	}
	return out["access_request"].(map[string]any)["id"].(string), key
}

// inviteAdmin confirms a request as an administrator and returns the new device and its access.
func inviteAdmin(t *testing.T, w *world, name string) (device, access map[string]any, secret string) {
	t.Helper()
	rid, key := joinAs(t, w, name)
	code, out := w.call("owner", "POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": fp(t, key), "admin": true})
	if code != http.StatusCreated {
		t.Fatalf("confirm: %d %v\n%s", code, out, w.logs.String())
	}
	access, _ = out["admin"].(map[string]any)
	if access == nil || out["member"] != nil {
		t.Fatalf("want administrator access and no member in %v", out)
	}
	secret = access["secret"].(string)
	w.secrets = append(w.secrets, secret)
	return out["peer"].(map[string]any), access, secret
}

// An administrator joins through an access request: its token administers that network only,
// works only through its own device, and does not outlive the token that invited it.
func TestInvitedAdministrator(t *testing.T) {
	w := newWorld(t)
	device, access, secret := inviteAdmin(t, w, "Marco Mac")
	token := access["token"].(map[string]any)
	if token["peer_id"] != device["id"] || token["owner"] != false {
		t.Fatalf("the token is not bound to the new device: %v", token)
	}
	if grants := token["grants"].(map[string]any); len(grants) != 1 || grants[w.A.ID] != "admin" {
		t.Fatalf("grants: %v", grants)
	}
	_, me := w.call("owner", "GET", "/v1/whoami", nil)
	inviter, err1 := time.Parse(time.RFC3339Nano, me["expires_at"].(string))
	invited, err2 := time.Parse(time.RFC3339Nano, token["expires_at"].(string))
	if err1 != nil || err2 != nil || invited.After(inviter) {
		t.Fatalf("the new token outlives the inviter's: %v, inviter %v", token["expires_at"], me["expires_at"])
	}

	as := func(method, path string, body any) (int, map[string]any) {
		return w.raw(w.A.ID, device["address"].(string), secret, method, path, body)
	}
	if code, out := as("GET", "/v1/networks/"+w.A.ID+"/peers", nil); code != 200 || len(out["peers"].([]any)) < 3 {
		t.Fatalf("an administrator sees every device: %d %v", code, out)
	}
	if code, _ := as("GET", "/v1/networks/"+w.B.ID, nil); code != http.StatusNotFound {
		t.Fatalf("the other network must be hidden: %d", code)
	}
	if code, _ := as("POST", "/v1/tokens", map[string]any{"name": "up", "owner": true}); code != http.StatusForbidden {
		t.Fatalf("an administrator must not make an owner: %d", code)
	}
	// The same secret from another device of the network.
	if code, _ := w.raw(w.A.ID, w.pa.Address, secret, "GET", "/v1/whoami", nil); code != http.StatusUnauthorized {
		t.Fatalf("the token must work only from its device: %d", code)
	}

	// Removing the rights leaves the device connected, and stops the token.
	if code, out := w.call("owner", "DELETE", "/v1/tokens/"+token["id"].(string), nil); code != 200 {
		t.Fatalf("remove the administrator: %d %v", code, out)
	}
	if code, _ := as("GET", "/v1/whoami", nil); code != http.StatusUnauthorized {
		t.Fatalf("a removed administrator must be refused: %d", code)
	}
	if code, out := w.call("adminA", "GET", "/v1/peers/"+device["id"].(string), nil); code != 200 || out["peer"].(map[string]any)["state"] != "active" {
		t.Fatalf("the device stays: %d %v", code, out)
	}
}

// Revoking the device revokes the administrator token born with it.
func TestRevokedDeviceEndsItsAdministrator(t *testing.T) {
	w := newWorld(t)
	device, access, _ := inviteAdmin(t, w, "Marco Mac")
	if code, out := w.call("owner", "POST", "/v1/peers/"+device["id"].(string)+"/revoke", nil); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	_, out := w.call("owner", "GET", "/v1/tokens", nil)
	id := access["token"].(map[string]any)["id"]
	for _, v := range out["tokens"].([]any) {
		if tk := v.(map[string]any); tk["id"] == id {
			if tk["revoked_at"] == nil {
				t.Fatalf("the token of a revoked device is still active: %v", tk)
			}
			return
		}
	}
	t.Fatalf("token %v not listed", id)
}

// Only an owner makes an administrator, and a refusal changes nothing.
func TestOnlyOwnersInviteAdministrators(t *testing.T) {
	w := newWorld(t)
	_, _, invited := inviteAdmin(t, w, "Marco Mac")
	rid, key := joinAs(t, w, "Lucia Mac")
	confirm := "/v1/access-requests/" + rid + "/confirm"
	body := map[string]any{"fingerprint": fp(t, key), "admin": true}
	for token, want := range map[string]int{"adminA": http.StatusForbidden, "operatorA": http.StatusForbidden, "viewerA": http.StatusForbidden, "adminB": http.StatusNotFound} {
		if code, out := w.call(token, "POST", confirm, body); code != want || out["admin"] != nil {
			t.Fatalf("%s: got %d %v, want %d", token, code, out, want)
		}
	}
	w.tok["invited"] = invited
	if code, _ := w.call("owner", "POST", confirm, map[string]any{"fingerprint": fp(t, key), "admin": true, "person_name": "Lucia"}); code != http.StatusBadRequest {
		t.Fatalf("an administrator and a person at once must be refused, got %d", code)
	}
	_, out := w.call("owner", "GET", "/v1/access-requests/"+rid, nil)
	if state := out["access_request"].(map[string]any)["state"]; state != "pending" {
		t.Fatalf("the request must still be pending, it is %v", state)
	}
	// An administrator still accepts an ordinary device.
	if code, out := w.call("adminA", "POST", confirm, map[string]any{"fingerprint": fp(t, key)}); code != http.StatusCreated || out["admin"] != nil {
		t.Fatalf("admin confirm: %d %v", code, out)
	}
}

// What only an owner does: remove devices and persons, change rights and the network.
func TestAdministratorLimits(t *testing.T) {
	w := newWorld(t)
	device, _, secret := inviteAdmin(t, w, "Marco Mac")
	other, otherAccess, _ := inviteAdmin(t, w, "Lucia Mac")
	_, added := w.call("owner", "POST", "/v1/networks/"+w.A.ID+"/peers", map[string]any{"name": "owner phone", "public_key": pub(t)})
	owners := added["peer"].(map[string]any)["id"].(string)
	as := func(method, path string, body any) (int, map[string]any) {
		return w.raw(w.A.ID, device["address"].(string), secret, method, path, body)
	}
	rid, key := joinAs(t, w, "Anna phone")
	code, out := as("POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": fp(t, key), "person_name": "Anna"})
	if code != http.StatusCreated {
		t.Fatalf("an administrator adds persons: %d %v", code, out)
	}
	w.secrets = append(w.secrets, out["member"].(map[string]any)["secret"].(string))
	anna := out["peer"].(map[string]any)["id"].(string)
	person := out["member"].(map[string]any)["person"].(map[string]any)["id"].(string)

	for _, c := range []struct {
		what, method, path string
		body               any
	}{
		{"revoke a device", "POST", "/v1/peers/" + anna + "/revoke", nil},
		{"revoke another administrator's device", "POST", "/v1/peers/" + other["id"].(string) + "/revoke", nil},
		{"disable a person", "POST", "/v1/persons/" + person + "/disable", nil},
		{"remove an administrator", "DELETE", "/v1/tokens/" + otherAccess["token"].(map[string]any)["id"].(string), nil},
		{"create a token", "POST", "/v1/tokens", map[string]any{"name": "more", "grants": map[string]string{w.A.ID: "operator"}}},
		{"change the network access", "PATCH", "/v1/networks/" + w.A.ID, map[string]any{"access": map[string]any{"peer_to_peer": true}}},
		{"change the endpoint", "PATCH", "/v1/networks/" + w.A.ID, map[string]any{"endpoint_host": "example.org"}},
		{"change the port", "PATCH", "/v1/networks/" + w.A.ID, map[string]any{"listen_port": 51830}},
		{"suspend an owner's device", "POST", "/v1/peers/" + owners + "/suspend", nil},
		{"change an owner's device", "PATCH", "/v1/peers/" + owners, map[string]any{"access": map[string]any{"peer_to_peer": true}}},
	} {
		if code, out := as(c.method, c.path, c.body); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("an administrator must not %s: %d %v", c.what, code, out)
		}
	}
	// Anyone else's device it suspends, resumes and changes.
	if code, out := as("PATCH", "/v1/peers/"+anna, map[string]any{"access": map[string]any{"peer_to_peer": true}}); code != 200 {
		t.Fatalf("change a device: %d %v", code, out)
	}
	for _, action := range []string{"suspend", "resume"} {
		if code, out := as("POST", "/v1/peers/"+anna+"/"+action, nil); code != 200 {
			t.Fatalf("%s: %d %v", action, code, out)
		}
	}
	// Its own token it may always give up.
	_, me := as("GET", "/v1/whoami", nil)
	if code, out := as("DELETE", "/v1/tokens/"+me["token_id"].(string), nil); code != 200 {
		t.Fatalf("give up its own rights: %d %v", code, out)
	}
}

// A suspension decided by an owner is lifted only by an owner.
func TestOwnerSuspensionStays(t *testing.T) {
	w := newWorld(t)
	_, out := w.call("adminA", "POST", "/v1/networks/"+w.A.ID+"/peers", map[string]any{"name": "tablet", "public_key": pub(t)})
	p := out["peer"].(map[string]any)
	if p["owner_device"] != false {
		t.Fatalf("a device added by an administrator is not an owner's: %v", p)
	}
	path := "/v1/peers/" + p["id"].(string)
	if code, out := w.call("owner", "POST", path+"/suspend", nil); code != 200 || out["peer"].(map[string]any)["suspended_by_owner"] != true {
		t.Fatalf("owner suspend: %d %v", code, out)
	}
	if code, out := w.call("adminA", "POST", path+"/resume", nil); code != http.StatusForbidden {
		t.Fatalf("an administrator must not lift an owner's suspension: %d %v", code, out)
	}
	if code, out := w.call("owner", "POST", path+"/resume", nil); code != 200 || out["peer"].(map[string]any)["suspended_by_owner"] != false {
		t.Fatalf("owner resume: %d %v", code, out)
	}
	for _, action := range []string{"suspend", "resume"} {
		if code, out := w.call("adminA", "POST", path+"/"+action, nil); code != 200 {
			t.Fatalf("%s: %d %v", action, code, out)
		}
	}
}

// Which devices are an owner's: those an owner adds for neither a person nor an administrator.
func TestOwnerDevices(t *testing.T) {
	w := newWorld(t)
	_, out := w.call("owner", "POST", "/v1/networks/"+w.A.ID+"/peers", map[string]any{"name": "phone", "public_key": pub(t)})
	if p := out["peer"].(map[string]any); p["owner_device"] != true {
		t.Fatalf("added by an owner: %v", p)
	}
	for name, c := range map[string]struct {
		body map[string]any
		want bool
	}{"mine": {map[string]any{}, true}, "person": {map[string]any{"person_name": "Anna"}, false}, "admin": {map[string]any{"admin": true}, false}} {
		rid, key := joinAs(t, w, name)
		c.body["fingerprint"] = fp(t, key)
		code, out := w.call("owner", "POST", "/v1/access-requests/"+rid+"/confirm", c.body)
		if code != http.StatusCreated || out["peer"].(map[string]any)["owner_device"] != c.want {
			t.Fatalf("%s: %d %v", name, code, out["peer"])
		}
		for _, k := range []string{"member", "admin"} {
			if a, ok := out[k].(map[string]any); ok {
				w.secrets = append(w.secrets, a["secret"].(string))
			}
		}
	}
}

// An administrator does not touch another administrator's devices: its Mac and what it added
// for no person.
func TestAdministratorsDoNotTouchEachOther(t *testing.T) {
	w := newWorld(t)
	marco, _, marcoSecret := inviteAdmin(t, w, "Marco Mac")
	lucia, _, luciaSecret := inviteAdmin(t, w, "Lucia Mac")
	as := func(device map[string]any, secret string) func(string, string, any) (int, map[string]any) {
		return func(method, path string, body any) (int, map[string]any) {
			return w.raw(w.A.ID, device["address"].(string), secret, method, path, body)
		}
	}
	asMarco, asLucia := as(marco, marcoSecret), as(lucia, luciaSecret)

	// Marco adds a phone directly and accepts a Mac as one of his own devices.
	_, out := asMarco("POST", "/v1/networks/"+w.A.ID+"/peers", map[string]any{"name": "marco phone", "public_key": pub(t)})
	phone := out["peer"].(map[string]any)
	rid, key := joinAs(t, w, "marco second mac")
	_, out = asMarco("POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": fp(t, key)})
	second := out["peer"].(map[string]any)
	for _, p := range []map[string]any{phone, second} {
		if p["managed_by"] != marco["id"] {
			t.Fatalf("a device an administrator adds is its own: %v", p)
		}
	}
	if marco["managed_by"] != marco["id"] {
		t.Fatalf("an invited administrator manages its own Mac: %v", marco)
	}

	change := map[string]any{"access": map[string]any{"peer_to_peer": true}}
	for _, target := range []map[string]any{marco, phone, second} {
		path := "/v1/peers/" + target["id"].(string)
		if code, out := asLucia("POST", path+"/suspend", nil); code != http.StatusForbidden {
			t.Errorf("suspend another administrator's %v: %d %v", target["name"], code, out)
		}
		if code, out := asLucia("PATCH", path, change); code != http.StatusForbidden {
			t.Errorf("change another administrator's %v: %d %v", target["name"], code, out)
		}
	}
	// A suspension on it is not hers to lift either.
	path := "/v1/peers/" + phone["id"].(string)
	if code, out := asMarco("POST", path+"/suspend", nil); code != 200 {
		t.Fatalf("suspend its own: %d %v", code, out)
	}
	if code, _ := asLucia("POST", path+"/resume", nil); code != http.StatusForbidden {
		t.Errorf("resume another administrator's device: %d", code)
	}
	if code, out := asMarco("POST", path+"/resume", nil); code != 200 {
		t.Fatalf("resume its own: %d %v", code, out)
	}
	if code, out := asMarco("PATCH", path, change); code != 200 {
		t.Fatalf("change its own: %d %v", code, out)
	}
	// The owner reaches all of them.
	if code, out := w.call("owner", "POST", path+"/suspend", nil); code != 200 {
		t.Fatalf("owner: %d %v", code, out)
	}
	// A person's device belongs to no administrator.
	rid, key = joinAs(t, w, "anna phone")
	_, out = asMarco("POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": fp(t, key), "person_name": "Anna"})
	w.secrets = append(w.secrets, out["member"].(map[string]any)["secret"].(string))
	anna := out["peer"].(map[string]any)
	if code, out := asLucia("POST", "/v1/peers/"+anna["id"].(string)+"/suspend", nil); code != 200 {
		t.Errorf("a person's device: %d %v", code, out)
	}
}
