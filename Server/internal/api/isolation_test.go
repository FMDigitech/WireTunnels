// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package api

// Negative isolation tests between two networks (PROGETTO-WTD.md 5.3 and 8, threat M5). They
// block a release: every route is tried with tokens of one network against the other, and a
// hidden resource must answer exactly like one that does not exist.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"wtd/internal/auth"
	"wtd/internal/domain"
	"wtd/internal/netcfg"
	"wtd/internal/reconcile"
	"wtd/internal/secrets"
	"wtd/internal/store"
	"wtd/internal/wgengine"
)

type world struct {
	t       *testing.T
	svc     *domain.Service
	h       http.Handler
	logs    *bytes.Buffer
	A, B    domain.Network
	pa, pb  domain.Peer // the peers the calls come from
	pa2     domain.Peer // a target peer in A
	pb2     domain.Peer // a target peer in B
	tok     map[string]string
	tokIDs  map[string]string
	secrets []string
}

const missingID = "00000000-0000-4000-8000-000000000000"

func newWorld(t *testing.T) *world {
	t.Helper()
	syscall.Umask(0o077)
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "keys"), 0o700)
	b := make([]byte, 32)
	rand.Read(b)
	st, err := store.Create(context.Background(), filepath.Join(dir, "wtd.db"), secrets.NewSecret(b))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	svc := domain.NewService(st, filepath.Join(dir, "keys"))
	rec := reconcile.New(svc, wgengine.NewFake(), &netcfg.Fake{}, 8640, log)
	control := NewControl(svc, rec, okHealth{}, "test", log)
	authn := auth.New(svc, log)
	// The test sets the network and source of each request through two headers; in wtd they
	// come from the listener and the TCP connection (auth.ConnContext).
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		src, _ := netip.ParseAddr(r.Header.Get("X-Test-Src"))
		r = r.WithContext(auth.WithConnection(r.Context(), r.Header.Get("X-Test-Net"), src))
		authn.Middleware(control).ServeHTTP(w, r)
	})
	ctx := context.Background()
	w := &world{t: t, svc: svc, h: h, logs: &logs, tok: map[string]string{}, tokIDs: map[string]string{}}
	w.A, _ = svc.CreateNetwork(ctx, "setup", domain.NewNetwork{Name: "a", Subnet: "10.66.0.0/24", ListenPort: 51820, EndpointHost: "h"})
	w.B, err = svc.CreateNetwork(ctx, "setup", domain.NewNetwork{Name: "b", Subnet: "10.67.0.0/24", ListenPort: 51821, EndpointHost: "h"})
	if err != nil {
		t.Fatal(err)
	}
	w.pa, _, _ = svc.AddPeer(ctx, "setup", w.A.ID, domain.NewPeer{Name: "pa", PublicKey: pub(t)})
	w.pa2, _, _ = svc.AddPeer(ctx, "setup", w.A.ID, domain.NewPeer{Name: "pa2", PublicKey: pub(t)})
	w.pb, _, _ = svc.AddPeer(ctx, "setup", w.B.ID, domain.NewPeer{Name: "pb", PublicKey: pub(t)})
	w.pb2, _, _ = svc.AddPeer(ctx, "setup", w.B.ID, domain.NewPeer{Name: "pb2", PublicKey: pub(t)})
	mk := func(name string, in domain.NewToken) {
		tk, s, err := svc.CreateToken(ctx, "setup", in, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		w.tok[name], w.tokIDs[name] = s, tk.ID
		w.secrets = append(w.secrets, s)
	}
	mk("owner", domain.NewToken{Name: "owner", Owner: true})
	mk("adminA", domain.NewToken{Name: "adminA", Grants: map[string]string{w.A.ID: "admin"}})
	mk("operatorA", domain.NewToken{Name: "operatorA", Grants: map[string]string{w.A.ID: "operator"}})
	mk("viewerA", domain.NewToken{Name: "viewerA", Grants: map[string]string{w.A.ID: "viewer"}})
	mk("adminB", domain.NewToken{Name: "adminB", Grants: map[string]string{w.B.ID: "admin"}})
	return w
}

// call sends a request with a token, from peer pa on network A (or pb on B for B's tokens).
func (w *world) call(token, method, path string, body any) (int, map[string]any) {
	w.t.Helper()
	net, src := w.A.ID, w.pa.Address
	if strings.HasSuffix(token, "B") {
		net, src = w.B.ID, w.pb.Address
	}
	return w.raw(net, src, w.tok[token], method, path, body)
}

func (w *world) raw(net, src, secret, method, path string, body any) (int, map[string]any) {
	w.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	req.Header.Set("X-Test-Net", net)
	req.Header.Set("X-Test-Src", src)
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (w *world) expand(s string) string {
	return strings.NewReplacer("{A}", w.A.ID, "{B}", w.B.ID, "{pa2}", w.pa2.ID, "{pb2}", w.pb2.ID,
		"{tokB}", w.tokIDs["adminB"], "{tokOwner}", w.tokIDs["owner"], "{tokViewerA}", w.tokIDs["viewerA"]).Replace(s)
}

func TestIsolationBetweenNetworks(t *testing.T) {
	w := newWorld(t)
	newKey := func() map[string]any { return map[string]any{"name": "x", "public_key": pub(t)} }
	cases := []struct {
		token, method, path string
		body                any
		code                int
	}{
		// A's admin against network B: everything is "not found".
		{"adminA", "GET", "/v1/networks/{B}", nil, 404},
		{"adminA", "GET", "/v1/networks/{B}/peers", nil, 404},
		{"adminA", "POST", "/v1/networks/{B}/peers", newKey(), 404},
		{"adminA", "GET", "/v1/peers/{pb2}", nil, 404},
		{"adminA", "GET", "/v1/peers/{pb2}/stats", nil, 404},
		{"adminA", "POST", "/v1/peers/{pb2}/suspend", nil, 404},
		{"adminA", "POST", "/v1/peers/{pb2}/resume", nil, 404},
		{"adminA", "POST", "/v1/peers/{pb2}/revoke", nil, 404},
		{"adminA", "GET", "/v1/audit?network_id={B}", nil, 404},
		{"adminA", "POST", "/v1/tokens", map[string]any{"name": "x", "grants": map[string]string{"{B}": "viewer"}}, 404},
		{"adminA", "POST", "/v1/tokens", map[string]any{"name": "x", "grants": map[string]string{"{A}": "viewer", "{B}": "viewer"}}, 404},
		{"adminA", "DELETE", "/v1/tokens/{tokB}", nil, 404},
		{"adminA", "DELETE", "/v1/tokens/{tokOwner}", nil, 404},
		// Server-wide actions need the owner.
		{"adminA", "POST", "/v1/networks", map[string]any{"name": "c", "subnet": "10.68.0.0/24", "listen_port": 51822, "endpoint_host": "h"}, 403},
		{"adminA", "POST", "/v1/tokens", map[string]any{"name": "x", "owner": true}, 403},
		// B's admin against A, the other way round.
		{"adminB", "GET", "/v1/networks/{A}", nil, 404},
		{"adminB", "POST", "/v1/peers/{pa2}/revoke", nil, 404},
		{"adminB", "DELETE", "/v1/tokens/{tokViewerA}", nil, 404},
		// Roles inside A.
		{"viewerA", "GET", "/v1/networks/{A}/peers", nil, 200},
		{"viewerA", "GET", "/v1/audit", nil, 200},
		{"viewerA", "POST", "/v1/networks/{A}/peers", newKey(), 403},
		{"viewerA", "POST", "/v1/peers/{pa2}/suspend", nil, 403},
		{"viewerA", "POST", "/v1/tokens", map[string]any{"name": "x", "grants": map[string]string{"{A}": "viewer"}}, 403},
		{"operatorA", "POST", "/v1/networks/{A}/peers", newKey(), 201},
		{"operatorA", "POST", "/v1/peers/{pa2}/suspend", nil, 200},
		{"operatorA", "POST", "/v1/peers/{pa2}/resume", nil, 200},
		{"operatorA", "POST", "/v1/tokens", map[string]any{"name": "x", "grants": map[string]string{"{A}": "viewer"}}, 403},
		{"operatorA", "DELETE", "/v1/tokens/{tokViewerA}", nil, 404},
		{"adminA", "GET", "/v1/networks/{A}", nil, 200},
		{"adminA", "POST", "/v1/tokens", map[string]any{"name": "x", "grants": map[string]string{"{A}": "admin"}}, 403},
		{"adminA", "DELETE", "/v1/tokens/{tokViewerA}", nil, 403},
		// The owner reaches both networks from either side.
		{"owner", "GET", "/v1/networks/{B}", nil, 200},
		{"owner", "GET", "/v1/peers/{pb2}", nil, 200},
	}
	for _, c := range cases {
		var body any = c.body
		if m, ok := c.body.(map[string]any); ok {
			b, _ := json.Marshal(m)
			json.Unmarshal([]byte(w.expand(string(b))), &body)
		}
		code, out := w.call(c.token, c.method, w.expand(c.path), body)
		if code != c.code {
			t.Errorf("%s %s %s: %d %v, want %d", c.token, c.method, c.path, code, out, c.code)
		}
	}
	// B's peers did not change through A's tokens.
	if p, _ := w.svc.GetPeer(context.Background(), w.pb2.ID); p.State != domain.StateActive {
		t.Fatalf("peer of B is %s", p.State)
	}
	if ps, _ := w.svc.ListPeers(context.Background(), w.B.ID); len(ps) != 2 {
		t.Fatalf("B has %d peers", len(ps))
	}
}

// A hidden network or peer answers byte for byte like a missing one, apart from the ID.
func TestHiddenLooksMissing(t *testing.T) {
	w := newWorld(t)
	for _, p := range [][2]string{
		{"/v1/networks/{B}", "/v1/networks/" + missingID},
		{"/v1/networks/{B}/peers", "/v1/networks/" + missingID + "/peers"},
		{"/v1/peers/{pb2}", "/v1/peers/" + missingID},
		{"/v1/peers/{pb2}/revoke", "/v1/peers/" + missingID + "/revoke"},
	} {
		method := "GET"
		if strings.HasSuffix(p[0], "revoke") {
			method = "POST"
		}
		c1, b1 := w.call("adminA", method, w.expand(p[0]), nil)
		c2, b2 := w.call("adminA", method, p[1], nil)
		e1 := strings.NewReplacer(w.B.ID, "ID", w.pb2.ID, "ID").Replace(b1["error"].(string))
		e2 := strings.ReplaceAll(b2["error"].(string), missingID, "ID")
		if c1 != c2 || e1 != e2 {
			t.Errorf("%s: %d %q vs missing %d %q", p[0], c1, e1, c2, e2)
		}
	}
}

func TestListsAreFiltered(t *testing.T) {
	w := newWorld(t)
	// Some activity in both networks, including refused attempts from A on B.
	w.call("owner", "POST", "/v1/peers/"+w.pb2.ID+"/suspend", nil)
	w.call("adminA", "POST", "/v1/peers/"+w.pa2.ID+"/suspend", nil)
	w.call("adminA", "POST", "/v1/peers/"+w.pb2.ID+"/revoke", nil)

	_, out := w.call("adminA", "GET", "/v1/networks", nil)
	nets := out["networks"].([]any)
	if len(nets) != 1 || nets[0].(map[string]any)["id"] != w.A.ID {
		t.Fatalf("adminA sees networks %v", nets)
	}
	_, out = w.call("owner", "GET", "/v1/networks", nil)
	if len(out["networks"].([]any)) != 2 {
		t.Fatal("owner does not see both networks")
	}

	_, out = w.call("adminA", "GET", "/v1/audit", nil)
	for _, e := range out["events"].([]any) {
		ev := e.(map[string]any)
		if ev["network_id"] != w.A.ID {
			t.Fatalf("adminA reads an event outside A: %v", ev)
		}
	}
	// The refused attempt is in B's log, where B's admin sees it.
	_, out = w.call("adminB", "GET", "/v1/audit", nil)
	found := false
	for _, e := range out["events"].([]any) {
		ev := e.(map[string]any)
		if ev["network_id"] != w.B.ID {
			t.Fatalf("adminB reads an event outside B: %v", ev)
		}
		if ev["outcome"] == "refused" && strings.Contains(ev["actor"].(string), w.tokIDs["adminA"]) {
			found = true
		}
	}
	if !found {
		t.Fatal("refused attempt from A not visible to B's admin")
	}

	// Tokens: A's admin sees only tokens limited to A (and itself), never the owner's or B's.
	_, out = w.call("adminA", "GET", "/v1/tokens", nil)
	for _, x := range out["tokens"].([]any) {
		tk := x.(map[string]any)
		if tk["owner"] == true || tk["grants"].(map[string]any)[w.B.ID] != nil {
			t.Fatalf("adminA sees token %v", tk)
		}
	}
	_, out = w.call("viewerA", "GET", "/v1/tokens", nil)
	if l := out["tokens"].([]any); len(l) != 1 || l[0].(map[string]any)["id"] != w.tokIDs["viewerA"] {
		t.Fatalf("viewerA sees tokens %v", l)
	}
}

func TestSourceAndTokenChecks(t *testing.T) {
	w := newWorld(t)
	good := w.tok["owner"]
	cases := []struct {
		name, net, src, secret string
		code                   int
	}{
		{"active peer", w.A.ID, w.pa.Address, good, 200},
		{"server address itself", w.A.ID, w.A.ServerAddress, good, 403},
		{"not a peer", w.A.ID, "10.66.0.200", good, 403},
		{"peer of B on A's listener", w.A.ID, w.pb.Address, good, 403},
		{"outside every network", w.A.ID, "192.0.2.10", good, 403},
		{"no token", w.A.ID, w.pa.Address, "", 401},
		{"made-up token", w.A.ID, w.pa.Address, "wtd_" + strings.Repeat("x", 43), 401},
	}
	for _, c := range cases {
		if code, out := w.raw(c.net, c.src, c.secret, "GET", "/v1/networks", nil); code != c.code {
			t.Errorf("%s: %d %v, want %d", c.name, code, out, c.code)
		}
	}
	// A suspended peer loses the API together with the tunnel.
	w.call("owner", "POST", "/v1/peers/"+w.pa2.ID+"/suspend", nil)
	if code, _ := w.raw(w.A.ID, w.pa2.Address, good, "GET", "/v1/networks", nil); code != 403 {
		t.Fatalf("suspended peer: %d", code)
	}
	// A revoked token stops at once.
	code, out := w.call("owner", "POST", "/v1/tokens", map[string]any{"name": "short", "grants": map[string]string{w.A.ID: "viewer"}, "expires_in_days": 1})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	secret := out["secret"].(string)
	w.secrets = append(w.secrets, secret)
	id := out["token"].(map[string]any)["id"].(string)
	if code, _ := w.raw(w.A.ID, w.pa.Address, secret, "GET", "/v1/whoami", nil); code != 200 {
		t.Fatalf("new token: %d", code)
	}
	if code, _ := w.call("owner", "DELETE", "/v1/tokens/"+id, nil); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := w.raw(w.A.ID, w.pa.Address, secret, "GET", "/v1/whoami", nil); code != 401 {
		t.Fatalf("revoked token: %d", code)
	}
	// A token revokes itself.
	if code, _ := w.call("viewerA", "DELETE", "/v1/tokens/"+w.tokIDs["viewerA"], nil); code != 200 {
		t.Fatalf("self-revoke: %d", code)
	}
}

func TestTokensDoNotOutliveTheirCreator(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	_, short, _ := w.svc.CreateToken(ctx, "setup", domain.NewToken{Name: "short", Owner: true, ExpiresInDays: 2}, time.Time{})
	w.secrets = append(w.secrets, short)
	code, out := w.raw(w.A.ID, w.pa.Address, short, "POST", "/v1/tokens", map[string]any{"name": "long", "owner": true, "expires_in_days": 365})
	if code != 201 {
		t.Fatalf("%d %v", code, out)
	}
	w.secrets = append(w.secrets, out["secret"].(string))
	exp, _ := time.Parse(time.RFC3339Nano, out["token"].(map[string]any)["expires_at"].(string))
	if exp.After(time.Now().Add(49 * time.Hour)) {
		t.Fatalf("child token expires %v, after its creator", exp)
	}
	_, me := w.raw(w.A.ID, w.pa.Address, short, "GET", "/v1/whoami", nil)
	if me["owner"] != true || me["expires_at"] == nil {
		t.Fatalf("whoami %v", me)
	}
}

// No token secret appears in any answer except the one that creates it, in the logs or in the
// audit log.
func TestSecretsStayHidden(t *testing.T) {
	w := newWorld(t)
	// Some activity first: a token created through the API, refused attempts, failed logins.
	code, out := w.call("owner", "POST", "/v1/tokens", map[string]any{"name": "app", "grants": map[string]string{w.A.ID: "viewer"}})
	if code != 201 {
		t.Fatalf("%d %v", code, out)
	}
	w.secrets = append(w.secrets, out["secret"].(string))
	w.call("adminA", "GET", "/v1/networks/"+w.B.ID, nil)
	w.raw(w.A.ID, w.pa.Address, "wtd_"+strings.Repeat("z", 43), "GET", "/v1/networks", nil)
	w.raw(w.A.ID, "10.66.0.250", w.tok["owner"], "GET", "/v1/networks", nil)
	var answers bytes.Buffer
	for _, p := range []string{"/v1/tokens", "/v1/audit", "/v1/networks", "/v1/whoami", "/v1/networks/" + w.A.ID + "/peers"} {
		_, out := w.call("owner", "GET", p, nil)
		b, _ := json.Marshal(out)
		answers.Write(b)
	}
	for _, s := range w.secrets {
		body := s[len(domain.TokenPrefix):]
		for what, text := range map[string]string{"answers": answers.String(), "logs": w.logs.String()} {
			if strings.Contains(text, body) || strings.Contains(text, domain.HashToken(s)) {
				t.Fatalf("token or its hash in the %s", what)
			}
		}
	}
	if !strings.Contains(w.logs.String(), "API request refused") {
		t.Fatal("failed authentication was not logged")
	}
}

// T4: the network's policy is the owner's, a device's override also the admin's; other networks
// see nothing.
func TestAccessPolicyRoutes(t *testing.T) {
	w := newWorld(t)
	lan := map[string]any{"access": map[string]any{"lan": true, "lan_prefixes": []string{"192.168.1.0/24"}}}
	internet := map[string]any{"access": map[string]any{"internet": true}}
	cases := []struct {
		token, method, path string
		body                any
		code                int
	}{
		{"viewerA", "PATCH", "/v1/networks/{A}", lan, 403},
		{"operatorA", "PATCH", "/v1/networks/{A}", lan, 403},
		{"operatorA", "PATCH", "/v1/peers/{pa2}", internet, 403},
		{"adminA", "PATCH", "/v1/networks/{B}", lan, 404},
		{"adminA", "PATCH", "/v1/peers/{pb2}", internet, 404},
		{"adminA", "GET", "/v1/peers/{pb2}/config", nil, 404},
		{"adminA", "PATCH", "/v1/networks/{A}", lan, 403},
		{"owner", "PATCH", "/v1/networks/{A}", map[string]any{}, 400},
		{"owner", "PATCH", "/v1/networks/{A}", map[string]any{"access": map[string]any{"lan_prefixes": []string{"10.67.0.0/24"}}}, 409},
		{"owner", "PATCH", "/v1/networks/{A}", lan, 200},
		{"adminA", "PATCH", "/v1/peers/{pa2}", internet, 200},
		{"viewerA", "GET", "/v1/peers/{pa2}/config", nil, 200},
	}
	for _, c := range cases {
		if code, out := w.call(c.token, c.method, w.expand(c.path), c.body); code != c.code {
			t.Errorf("%s %s %s: %d %v, want %d", c.token, c.method, c.path, code, out, c.code)
		}
	}
	_, out := w.call("viewerA", "GET", "/v1/peers/"+w.pa2.ID+"/config", nil)
	ips := out["client_config"].(map[string]any)["allowed_ips"].([]any)
	if len(ips) != 2 || ips[0] != "0.0.0.0/0" {
		t.Fatalf("config after internet override: %v", ips)
	}
	_, out = w.call("viewerA", "GET", "/v1/peers/"+w.pa.ID, nil)
	if eff := out["peer"].(map[string]any)["effective_access"].(map[string]any); eff["lan"] != true || eff["internet"] != false {
		t.Fatalf("pa effective %v", eff)
	}
	// B did not change.
	_, out = w.call("owner", "GET", "/v1/networks/"+w.B.ID, nil)
	if acc := out["network"].(map[string]any)["access"].(map[string]any); acc["lan"] != false || len(acc["lan_prefixes"].([]any)) != 0 {
		t.Fatalf("B changed: %v", acc)
	}
}
