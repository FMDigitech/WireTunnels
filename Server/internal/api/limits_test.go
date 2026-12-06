// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package api

// What a token must not be able to do by going around a rule: take another right, shed a
// restriction, use up shared resources, or act after it was revoked.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"wtd/internal/netcfg"
	"wtd/internal/reconcile"
	"wtd/internal/wgengine"
)

type member struct {
	w      *world
	secret string
	person string
	device map[string]any
}

func (m member) id() string { return m.device["id"].(string) }

func (m member) do(method, path string, body any) (int, map[string]any) {
	return m.w.raw(m.w.A.ID, m.device["address"].(string), m.secret, method, path, body)
}

func (m member) add(key string) (int, map[string]any) {
	return m.do("POST", "/v1/networks/"+m.w.A.ID+"/peers", map[string]any{"name": "more", "public_key": key})
}

// join confirms a new device with token, for a new person (name) or an existing one (id).
func join(t *testing.T, w *world, token, name, personID string) (int, member) {
	t.Helper()
	rid, key := joinAs(t, w, "joining")
	body := map[string]any{"fingerprint": fp(t, key), "person_name": name, "person_id": personID}
	code, out := w.call(token, "POST", "/v1/access-requests/"+rid+"/confirm", body)
	m := member{w: w}
	if got, ok := out["member"].(map[string]any); ok {
		m.secret = got["secret"].(string)
		m.person = got["person"].(map[string]any)["id"].(string)
		m.device = out["peer"].(map[string]any)
		w.secrets = append(w.secrets, m.secret)
	}
	return code, m
}

func joined(t *testing.T, w *world, token, name, personID string) member {
	t.Helper()
	code, m := join(t, w, token, name, personID)
	if code != http.StatusCreated || m.secret == "" {
		t.Fatalf("confirm with %s for %q%q: %d", token, name, personID, code)
	}
	return m
}

// An operator or administrator may add a device to a person, but the access it receives for it
// must not carry the revocation right over the person's other devices, which only owners and
// the person have.
func TestStaffConfirmationGivesNoRevocationOfOtherDevices(t *testing.T) {
	for _, staff := range []string{"adminA", "operatorA"} {
		t.Run(staff, func(t *testing.T) {
			w := newWorld(t)
			anna := joined(t, w, "owner", "Anna", "")
			mine := joined(t, w, staff, "", anna.person)
			if code, out := mine.do("POST", "/v1/peers/"+anna.id()+"/revoke", nil); code != http.StatusForbidden {
				t.Fatalf("revoke the person's device: %d %v", code, out)
			}
			// The new device may still leave.
			if code, out := mine.do("POST", "/v1/peers/"+mine.id()+"/revoke", nil); code != 200 {
				t.Fatalf("revoke itself: %d %v", code, out)
			}
		})
	}
}

// What an owner confirms keeps the person's rights.
func TestPersonStillRemovesItsOwnDevices(t *testing.T) {
	w := newWorld(t)
	anna := joined(t, w, "adminA", "Anna", "")
	second := joined(t, w, "owner", "", anna.person)
	if code, out := second.do("POST", "/v1/peers/"+anna.id()+"/revoke", nil); code != 200 {
		t.Fatalf("a device an owner confirmed: %d %v", code, out)
	}
}

func TestStaffAddOnlyToPersonsOfTheNetwork(t *testing.T) {
	w := newWorld(t)
	anna := joined(t, w, "owner", "Anna", "")
	// A person known only on network A is, for B's administrator, no person at all.
	key := pub(t)
	code, out := w.call("adminB", "POST", "/v1/networks/"+w.B.ID+"/access-requests", map[string]any{"name": "x", "public_key": key})
	if code != http.StatusCreated {
		t.Fatalf("request: %d %v", code, out)
	}
	rid := out["access_request"].(map[string]any)["id"].(string)
	code, out = w.call("adminB", "POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": fp(t, key), "person_id": anna.person})
	if code != http.StatusNotFound {
		t.Fatalf("a person of another network: %d %v", code, out)
	}
}

func openNetwork(t *testing.T, w *world) {
	t.Helper()
	access := map[string]any{"internet": true, "lan": true, "lan_prefixes": []string{"192.168.1.0/24"}, "peer_to_peer": true}
	if code, out := w.call("owner", "PATCH", "/v1/networks/"+w.A.ID, map[string]any{"access": access}); code != 200 {
		t.Fatalf("network access: %d %v", code, out)
	}
}

func TestNewDeviceKeepsThePersonsRestrictions(t *testing.T) {
	w := newWorld(t)
	openNetwork(t, w)
	anna := joined(t, w, "owner", "Anna", "")
	closed := map[string]any{"access": map[string]any{"internet": false, "lan": false, "peer_to_peer": false}}
	if code, out := w.call("adminA", "PATCH", "/v1/peers/"+anna.id(), closed); code != 200 {
		t.Fatalf("restrict: %d %v", code, out)
	}
	restricted := func(what string, code int, out map[string]any) {
		t.Helper()
		if code != http.StatusCreated {
			t.Fatalf("%s: %d %v", what, code, out)
		}
		eff := out["peer"].(map[string]any)["effective_access"].(map[string]any)
		if eff["internet"] != false || eff["lan"] != false || eff["peer_to_peer"] != false {
			t.Fatalf("%s got more than the person's device: %v", what, eff)
		}
		if ips := out["client_config"].(map[string]any)["allowed_ips"].([]any); len(ips) != 1 {
			t.Fatalf("%s: configuration %v", what, ips)
		}
	}
	code, out := anna.add(pub(t))
	restricted("a device the person adds", code, out)
	rid, key := joinAs(t, w, "again")
	code, out = w.call("operatorA", "POST", "/v1/access-requests/"+rid+"/confirm", map[string]any{"fingerprint": fp(t, key), "person_id": anna.person})
	restricted("a device an operator confirms", code, out)
	w.secrets = append(w.secrets, out["member"].(map[string]any)["secret"].(string))
}

func TestOwnerSuspensionIsNotGoneAround(t *testing.T) {
	w := newWorld(t)
	anna := joined(t, w, "owner", "Anna", "")
	added := func() string {
		t.Helper()
		code, out := anna.add(pub(t))
		if code != http.StatusCreated {
			t.Fatalf("add: %d %v", code, out)
		}
		return out["peer"].(map[string]any)["id"].(string)
	}
	phone, lost := added(), added()
	if code, out := w.call("owner", "POST", "/v1/peers/"+phone+"/suspend", nil); code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	if code, out := anna.add(pub(t)); code != http.StatusConflict {
		t.Fatalf("another device while one is suspended by the owner: %d %v", code, out)
	}
	if code, out := anna.do("POST", "/v1/peers/"+phone+"/revoke", nil); code != http.StatusConflict {
		t.Fatalf("revoking the suspended device to add it again: %d %v", code, out)
	}
	if code, _ := join(t, w, "operatorA", "", anna.person); code != http.StatusConflict {
		t.Fatalf("an operator adds a device to the suspended person: %d", code)
	}
	// A lost device can still be removed, and the owner still decides.
	if code, out := anna.do("POST", "/v1/peers/"+lost+"/revoke", nil); code != 200 {
		t.Fatalf("remove another device: %d %v", code, out)
	}
	joined(t, w, "owner", "", anna.person)
	if code, out := w.call("owner", "POST", "/v1/peers/"+phone+"/resume", nil); code != 200 {
		t.Fatalf("resume: %d %v", code, out)
	}
	if code, out := anna.add(pub(t)); code != http.StatusCreated {
		t.Fatalf("after the resume: %d %v", code, out)
	}
}

// Every revocation keeps its address out of use for a day: a person must not be able to use up
// the network that way.
func TestMemberCannotUseUpTheAddresses(t *testing.T) {
	w := newWorld(t)
	anna := joined(t, w, "owner", "Anna", "")
	refused := false
	for range 15 {
		code, out := anna.add(pub(t))
		if code == http.StatusConflict {
			refused = true
			break
		}
		if code != http.StatusCreated {
			t.Fatalf("add: %d %v", code, out)
		}
		if code, out := anna.do("POST", "/v1/peers/"+out["peer"].(map[string]any)["id"].(string)+"/revoke", nil); code != 200 {
			t.Fatalf("revoke: %d %v", code, out)
		}
	}
	if !refused {
		t.Fatal("a member adds and removes devices without a limit")
	}
	if code, out := w.call("owner", "POST", "/v1/networks/"+w.A.ID+"/peers", map[string]any{"name": "owner's", "public_key": pub(t)}); code != http.StatusCreated {
		t.Fatalf("the owner adds a device: %d %v", code, out)
	}
}

func TestMemberHasAMaximumOfDevices(t *testing.T) {
	w := newWorld(t)
	anna := joined(t, w, "owner", "Anna", "")
	devices := 1
	for range 15 {
		if code, _ := anna.add(pub(t)); code != http.StatusCreated {
			break
		}
		devices++
	}
	if devices != 10 {
		t.Fatalf("a person holds %d devices, want at most 10", devices)
	}
}

func events(t *testing.T, w *world, query string) []map[string]any {
	t.Helper()
	code, out := w.call("owner", "GET", "/v1/audit"+query, nil)
	if code != 200 {
		t.Fatalf("audit %s: %d %v", query, code, out)
	}
	var evs []map[string]any
	for _, e := range out["events"].([]any) {
		evs = append(evs, e.(map[string]any))
	}
	return evs
}

func TestRefusedRequestsCannotFloodTheAudit(t *testing.T) {
	w := newWorld(t)
	anna := joined(t, w, "owner", "Anna", "")
	if code, out := w.call("adminA", "POST", "/v1/peers/"+w.pa2.ID+"/suspend", nil); code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	before := len(events(t, w, "?limit=1000"))

	// A made-up network ID of any length: nothing of it is kept, here or in the log.
	long := strings.Repeat("A", 60_000)
	logged := w.logs.Len()
	if code, _ := anna.do("POST", "/v1/tokens", map[string]any{"name": "x", "grants": map[string]string{long: "viewer"}}); code != http.StatusNotFound {
		t.Fatalf("token for a made-up network: %d", code)
	}
	if grown := w.logs.Len() - logged; grown > 2_000 {
		t.Fatalf("the log grew by %d bytes", grown)
	}
	for _, e := range events(t, w, "?limit=1000") {
		if id, _ := e["network_id"].(string); len(id) > 36 {
			t.Fatalf("%d bytes of the caller's choice in the audit log", len(id))
		}
	}

	for range 30 {
		anna.do("GET", "/v1/networks/"+w.A.ID, nil)
	}
	after := events(t, w, "?limit=1000")
	if got := len(after) - before; got > 2 {
		t.Fatalf("31 refused requests added %d events", got)
	}

	// Older events stay reachable behind newer ones.
	page := events(t, w, "?limit=2")
	oldest := int64(page[len(page)-1]["id"].(float64))
	older := events(t, w, "?limit=1000&before="+strconv.FormatInt(oldest, 10))
	if len(older) != len(after)-2 || int64(older[0]["id"].(float64)) >= oldest {
		t.Fatalf("the page before %d: %d events of %d", oldest, len(older), len(after))
	}
	for _, e := range events(t, w, "?outcome=ok&limit=1000") {
		if e["outcome"] != "ok" {
			t.Fatalf("outcome filter: %v", e)
		}
	}
	for _, query := range []string{"?before=x", "?before=-1", "?outcome=nope"} {
		if code, _ := w.call("owner", "GET", "/v1/audit"+query, nil); code != http.StatusBadRequest {
			t.Errorf("audit %s: %d, want 400", query, code)
		}
	}
}

// revokingBody revokes a token while its request is being read.
type revokingBody struct {
	r      io.Reader
	revoke func()
}

func (b *revokingBody) Read(p []byte) (int, error) {
	if b.revoke != nil {
		b.revoke()
		b.revoke = nil
	}
	return b.r.Read(p)
}

func TestRevocationStopsARequestAlreadyOpen(t *testing.T) {
	w := newWorld(t)
	before, _ := w.svc.ListTokens(context.Background())
	body, _ := json.Marshal(map[string]any{"name": "later", "owner": true})
	req := httptest.NewRequest("POST", "/v1/tokens", &revokingBody{r: bytes.NewReader(body), revoke: func() {
		if _, err := w.svc.RevokeToken(context.Background(), "test", w.tokIDs["owner"]); err != nil {
			t.Fatal(err)
		}
	}})
	req.Header.Set("X-Test-Net", w.A.ID)
	req.Header.Set("X-Test-Src", w.pa.Address)
	req.Header.Set("Authorization", "Bearer "+w.tok["owner"])
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("a request whose token was revoked: %d %s", rec.Code, rec.Body)
	}
	if after, _ := w.svc.ListTokens(context.Background()); len(after) != len(before) {
		t.Fatalf("a token was created after the revocation: %d, then %d", len(before), len(after))
	}
}

// A caller that goes away must not cut short the pass that applies its change.
func TestApplyOutlivesTheCaller(t *testing.T) {
	w := newWorld(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := &Control{rec: reconcile.New(w.svc, wgengine.NewFake(), &netcfg.Fake{}, 8640, log), log: log}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if applied, msg := c.apply(gone); !applied {
		t.Fatalf("apply: %s", msg)
	}
}
