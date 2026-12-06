// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package api

import (
	"encoding/json"
	"strings"
	"testing"

	"wtd/internal/fingerprint"
	"wtd/internal/wgengine"
)

func fp(t *testing.T, pub string) string {
	k, err := wgengine.ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint.Of(k)
}

// T3 acceptance: no peer without the confirmed fingerprint; a key already in use is refused.
func TestAccessRequestFlow(t *testing.T) {
	w := newWorld(t)
	key := pub(t)
	code, out := w.call("operatorA", "POST", "/v1/networks/"+w.A.ID+"/access-requests", map[string]any{"name": "Anna's phone", "public_key": key})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), fp(t, key)) || strings.Contains(string(b), strings.ReplaceAll(fp(t, key), "-", "")) {
		t.Fatal("the answer contains the fingerprint")
	}
	rid := out["access_request"].(map[string]any)["id"].(string)
	_, peers := w.call("owner", "GET", "/v1/networks/"+w.A.ID+"/peers", nil)
	before := len(peers["peers"].([]any))

	// Confirming without a fingerprint, or with a wrong one, creates nothing.
	if code, _ := w.call("operatorA", "POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{}); code != 400 {
		t.Fatalf("empty fingerprint: %d", code)
	}
	wrong := "0000-0000-0000"
	if wrong == fp(t, key) {
		wrong = "1111-1111-1111"
	}
	code, out = w.call("operatorA", "POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": wrong})
	if code != 409 || out["access_request"].(map[string]any)["attempts"] != float64(1) {
		t.Fatalf("wrong fingerprint: %d %v", code, out)
	}
	_, peers = w.call("owner", "GET", "/v1/networks/"+w.A.ID+"/peers", nil)
	if len(peers["peers"].([]any)) != before {
		t.Fatal("a peer appeared without confirmation")
	}

	// The right fingerprint creates the peer and applies it.
	code, out = w.call("operatorA", "POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": fp(t, key)})
	if code != 201 || out["applied"] != true || out["peer"].(map[string]any)["public_key"] != key ||
		out["access_request"].(map[string]any)["state"] != "confirmed" {
		t.Fatalf("confirm: %d %v", code, out)
	}
	cfg := out["client_config"].(map[string]any)
	if cfg["server_public_key"] != w.A.ServerPublicKey {
		t.Fatalf("client config %v", cfg)
	}
	b, _ = json.Marshal(cfg)
	if strings.Contains(strings.ToLower(string(b)), "private") {
		t.Fatal("client config mentions a private key")
	}

	// The same key again, in any network: refused at once.
	for _, n := range []string{w.A.ID, w.B.ID} {
		code, out := w.call("owner", "POST", "/v1/networks/"+n+"/access-requests", map[string]any{"name": "again", "public_key": key})
		if code != 409 {
			t.Fatalf("key in use, network %s: %d %v", n, code, out)
		}
	}
}

func TestAccessRequestIsolationAndRoles(t *testing.T) {
	w := newWorld(t)
	_, out := w.call("owner", "POST", "/v1/networks/"+w.B.ID+"/access-requests", map[string]any{"name": "b-device", "public_key": pub(t)})
	ridB := out["access_request"].(map[string]any)["id"].(string)
	keyA := pub(t)
	_, out = w.call("owner", "POST", "/v1/networks/"+w.A.ID+"/access-requests", map[string]any{"name": "a-device", "public_key": keyA})
	ridA := out["access_request"].(map[string]any)["id"].(string)
	cases := []struct {
		token, method, path string
		body                any
		code                int
	}{
		{"adminA", "GET", "/v1/networks/" + w.B.ID + "/access-requests", nil, 404},
		{"adminA", "POST", "/v1/networks/" + w.B.ID + "/access-requests", map[string]any{"name": "x", "public_key": pub(t)}, 404},
		{"adminA", "GET", "/v1/access-requests/" + ridB, nil, 404},
		{"adminA", "POST", "/v1/access-requests/" + ridB + "/confirm", map[string]any{"fingerprint": "0000-0000-0000"}, 404},
		{"adminA", "POST", "/v1/access-requests/" + ridB + "/reject", nil, 404},
		{"adminA", "GET", "/v1/access-requests/" + missingID, nil, 404},
		{"viewerA", "GET", "/v1/networks/" + w.A.ID + "/access-requests", nil, 200},
		{"viewerA", "GET", "/v1/access-requests/" + ridA, nil, 200},
		{"viewerA", "POST", "/v1/networks/" + w.A.ID + "/access-requests", map[string]any{"name": "x", "public_key": pub(t)}, 403},
		{"viewerA", "POST", "/v1/access-requests/" + ridA + "/confirm", map[string]any{"fingerprint": fp(t, keyA)}, 403},
		{"viewerA", "POST", "/v1/access-requests/" + ridA + "/reject", nil, 403},
		{"adminB", "POST", "/v1/access-requests/" + ridA + "/confirm", map[string]any{"fingerprint": fp(t, keyA)}, 404},
	}
	for _, c := range cases {
		if code, out := w.call(c.token, c.method, c.path, c.body); code != c.code {
			t.Errorf("%s %s %s: %d %v, want %d", c.token, c.method, c.path, code, out, c.code)
		}
	}
	// None of the refused calls touched the requests.
	for _, rid := range []string{ridA, ridB} {
		_, out := w.call("owner", "GET", "/v1/access-requests/"+rid, nil)
		if r := out["access_request"].(map[string]any); r["state"] != "pending" || r["attempts"] != float64(0) {
			t.Fatalf("request changed: %v", r)
		}
	}
	// A hidden request looks exactly like a missing one.
	_, b1 := w.call("adminA", "GET", "/v1/access-requests/"+ridB, nil)
	_, b2 := w.call("adminA", "GET", "/v1/access-requests/"+missingID, nil)
	if strings.ReplaceAll(b1["error"].(string), ridB, "ID") != strings.ReplaceAll(b2["error"].(string), missingID, "ID") {
		t.Fatalf("%v vs %v", b1, b2)
	}
}
