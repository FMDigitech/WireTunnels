// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"wtd/internal/authz"
	"wtd/internal/domain"
	"wtd/internal/reconcile"
	"wtd/internal/wgengine"
)

// The management API is served in two places with the same routes:
//   - the local Unix socket (mode 0600, inside the private data directory): whoever can open it
//     can already read the key files, so it acts as the owner. The app reaches it through SSH
//     for the first setup, and creates its first token there;
//   - the network listeners on each network's server address, behind token authentication
//     (package auth).
// Every route asks authz before acting, and the queries that follow carry the network filter.

// ApplyTimeout bounds how long a state change waits for the engine before answering.
const ApplyTimeout = 4 * time.Second

// Control serves the management API.
type Control struct {
	svc    *domain.Service
	rec    *reconcile.Reconciler
	health Health
	ver    string
	log    *slog.Logger
}

// NewControl returns the management API handler. It expects an authz.Identity in the request
// context (ConnContext for the socket, auth.Middleware for the network) and refuses requests
// without one.
func NewControl(svc *domain.Service, rec *reconcile.Reconciler, health Health, version string, log *slog.Logger) http.Handler {
	c := &Control{svc: svc, rec: rec, health: health, ver: version, log: log}
	mux := http.NewServeMux()
	mux.Handle("GET /v1/health", NewHandler(version, health))
	mux.HandleFunc("GET /v1/whoami", c.whoami)
	mux.HandleFunc("GET /v1/networks", c.listNetworks)
	mux.HandleFunc("POST /v1/networks", c.createNetwork)
	mux.HandleFunc("GET /v1/networks/{id}", c.getNetwork)
	mux.HandleFunc("PATCH /v1/networks/{id}", c.patchNetwork)
	mux.HandleFunc("GET /v1/networks/{id}/peers", c.listPeers)
	mux.HandleFunc("POST /v1/networks/{id}/peers", c.addPeer)
	mux.HandleFunc("GET /v1/peers/{id}", c.getPeer)
	mux.HandleFunc("PATCH /v1/peers/{id}", c.patchPeer)
	mux.HandleFunc("GET /v1/peers/{id}/config", c.peerConfig)
	mux.HandleFunc("GET /v1/peers/{id}/stats", c.peerStats)
	for _, a := range []string{domain.ActionSuspend, domain.ActionResume, domain.ActionRevoke} {
		mux.HandleFunc("POST /v1/peers/{id}/"+a, c.changeState(a))
	}
	mux.HandleFunc("GET /v1/networks/{id}/access-requests", c.listRequests)
	mux.HandleFunc("POST /v1/networks/{id}/access-requests", c.createRequest)
	mux.HandleFunc("GET /v1/access-requests/{id}", c.getRequest)
	mux.HandleFunc("POST /v1/access-requests/{id}/confirm", c.confirmRequest)
	mux.HandleFunc("POST /v1/access-requests/{id}/reject", c.rejectRequest)
	mux.HandleFunc("GET /v1/networks/{id}/persons", c.listPersons)
	mux.HandleFunc("POST /v1/persons/{id}/disable", c.disablePerson)
	mux.HandleFunc("GET /v1/audit", c.audit)
	mux.HandleFunc("GET /v1/tokens", c.listTokens)
	mux.HandleFunc("POST /v1/tokens", c.createToken)
	mux.HandleFunc("DELETE /v1/tokens/{id}", c.revokeToken)
	return jsonErrors(mux)
}

// ListenControl opens the Unix socket with mode 0600. A stale socket left by a crash is
// replaced; anything else at that path is an error. The caller holds the data directory lock.
func ListenControl(path string) (net.Listener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// ConnContext is the ConnContext of the control socket: the caller is the local owner, and its
// user ID goes in the audit log.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	actor := "control-socket"
	if uid, ok := peerUID(c); ok {
		actor = fmt.Sprintf("control-socket uid=%d", uid)
	}
	return authz.WithIdentity(ctx, authz.Identity{Actor: actor, Owner: true})
}

func errBody(msg string) map[string]string { return map[string]string{"error": msg} }

// ident returns the caller, or answers 500 if authentication did not run (fail closed).
func (c *Control) ident(w http.ResponseWriter, r *http.Request) (authz.Identity, bool) {
	id, ok := authz.FromContext(r.Context())
	if !ok {
		c.log.Error("request without identity; refusing", "path", r.URL.Path)
		writeJSON(w, http.StatusInternalServerError, errBody("internal error, see the wtd log"))
	}
	return id, ok
}

// fail maps domain errors to status codes; anything else is logged and hidden.
func (c *Control) fail(w http.ResponseWriter, r *http.Request, err error) {
	var de *domain.Error
	if errors.As(err, &de) {
		code := map[domain.Kind]int{domain.KindInvalid: 400, domain.KindNotFound: 404, domain.KindConflict: 409, domain.KindState: 409,
			domain.KindUnauthorized: 401}[de.Kind]
		writeJSON(w, code, errBody(de.Msg))
		return
	}
	c.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	writeJSON(w, http.StatusInternalServerError, errBody("internal error, see the wtd log"))
}

// deny answers a refused authorisation and records it. Hidden looks exactly like a missing
// resource, so other networks cannot learn what exists.
func (c *Control) deny(w http.ResponseWriter, r *http.Request, id authz.Identity, d authz.Decision, what, action, networkID, peerID string) {
	if err := c.svc.AuditRefused(r.Context(), id.Actor, action, networkID, peerID); err != nil {
		c.log.Error("audit of a refused request failed", "error", err)
	}
	// The network ID may be what the caller sent: a UUID is 36 characters.
	logged := networkID
	if len(logged) > 36 {
		logged = logged[:36] + "…"
	}
	c.log.Warn("request refused by authorisation", "actor", id.Actor, "action", action, "network", logged)
	if d == authz.Hidden {
		writeJSON(w, http.StatusNotFound, errBody(what+" not found"))
		return
	}
	writeJSON(w, http.StatusForbidden, errBody("your token does not allow this"))
}

// network loads a network the caller may act on, or answers.
func (c *Control) network(w http.ResponseWriter, r *http.Request, a authz.Action, action string) (domain.Network, authz.Identity, bool) {
	id, ok := c.ident(w, r)
	if !ok {
		return domain.Network{}, id, false
	}
	nid := r.PathValue("id")
	n, err := c.svc.GetNetwork(r.Context(), nid)
	if err != nil {
		c.fail(w, r, err)
		return n, id, false
	}
	if d := authz.Can(id, n.ID, a); d != authz.Allow {
		c.deny(w, r, id, d, "network "+nid, action, n.ID, "")
		return n, id, false
	}
	return n, id, true
}

// peer loads a peer the caller may act on, or answers.
func (c *Control) peer(w http.ResponseWriter, r *http.Request, a authz.Action, action string) (domain.Peer, authz.Identity, bool) {
	id, ok := c.ident(w, r)
	if !ok {
		return domain.Peer{}, id, false
	}
	pid := r.PathValue("id")
	p, err := c.svc.GetPeer(r.Context(), pid)
	if err != nil {
		c.fail(w, r, err)
		return p, id, false
	}
	if d := authz.CanPeer(id, p.NetworkID, p.PersonID, a); d != authz.Allow {
		c.deny(w, r, id, d, "peer "+pid, action, p.NetworkID, p.ID)
		return p, id, false
	}
	return p, id, true
}

// decode reads one JSON object of at most 64 KiB and rejects unknown fields.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("invalid JSON body: "+err.Error()))
		return false
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, errBody("the body must contain a single JSON object"))
		return false
	}
	return true
}

// WhoAmI is the body of GET /v1/whoami: what the caller's token can do.
type WhoAmI struct {
	Actor     string                `json:"actor"`
	TokenID   string                `json:"token_id,omitempty"`
	Owner     bool                  `json:"owner"`
	Grants    map[string]authz.Role `json:"grants"`
	ExpiresAt *time.Time            `json:"expires_at,omitempty"`
	PersonID  string                `json:"person_id,omitempty"`
}

func (c *Control) whoami(w http.ResponseWriter, r *http.Request) {
	id, ok := c.ident(w, r)
	if !ok {
		return
	}
	resp := WhoAmI{Actor: id.Actor, TokenID: id.TokenID, Owner: id.Owner, Grants: id.Grants, PersonID: id.PersonID}
	if resp.Grants == nil {
		resp.Grants = map[string]authz.Role{}
	}
	if !id.ExpiresAt.IsZero() {
		t := id.ExpiresAt
		resp.ExpiresAt = &t
	}
	writeJSON(w, 200, resp)
}

func (c *Control) listNetworks(w http.ResponseWriter, r *http.Request) {
	id, ok := c.ident(w, r)
	if !ok {
		return
	}
	ns, err := c.svc.ListNetworks(r.Context())
	if err != nil {
		c.fail(w, r, err)
		return
	}
	out := []domain.Network{}
	for _, n := range ns {
		if authz.Sees(id, n.ID) {
			out = append(out, n)
		}
	}
	writeJSON(w, 200, map[string]any{"networks": out})
}

func (c *Control) createNetwork(w http.ResponseWriter, r *http.Request) {
	id, ok := c.ident(w, r)
	if !ok {
		return
	}
	if !id.Owner {
		c.deny(w, r, id, authz.Forbidden, "", "network.create", "", "")
		return
	}
	var in domain.NewNetwork
	if !decode(w, r, &in) {
		return
	}
	n, err := c.svc.CreateNetwork(r.Context(), id.Actor, in)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	applied, applyErr := c.apply(r.Context())
	writeJSON(w, 201, map[string]any{"network": n, "applied": applied, "apply_error": applyErr})
}

func (c *Control) getNetwork(w http.ResponseWriter, r *http.Request) {
	n, _, ok := c.network(w, r, authz.ReadNetwork, "network.read")
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"network": n})
}

func (c *Control) listPeers(w http.ResponseWriter, r *http.Request) {
	if id, ok := authz.FromContext(r.Context()); ok && authz.IsMember(id, r.PathValue("id")) {
		// A member sees only its own person's devices.
		ps, err := c.svc.ListPeers(r.Context(), r.PathValue("id"))
		if err != nil {
			c.fail(w, r, err)
			return
		}
		own := []domain.Peer{}
		for _, p := range ps {
			if p.PersonID == id.PersonID {
				own = append(own, p)
			}
		}
		writeJSON(w, 200, map[string]any{"peers": own})
		return
	}
	n, _, ok := c.network(w, r, authz.ReadNetwork, "peer.list")
	if !ok {
		return
	}
	ps, err := c.svc.ListPeers(r.Context(), n.ID)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"peers": ps})
}

func (c *Control) addPeer(w http.ResponseWriter, r *http.Request) {
	var n domain.Network
	var id authz.Identity
	if who, ok := authz.FromContext(r.Context()); ok && authz.IsMember(who, r.PathValue("id")) {
		// A member adds devices for its own person only.
		got, err := c.svc.GetNetwork(r.Context(), r.PathValue("id"))
		if err != nil {
			c.fail(w, r, err)
			return
		}
		n, id = got, who
	} else {
		var ok bool
		if n, id, ok = c.network(w, r, authz.WritePeers, "peer.create"); !ok {
			return
		}
	}
	var in domain.NewPeer
	if !decode(w, r, &in) {
		return
	}
	if authz.IsMember(id, n.ID) {
		in.PersonID = id.PersonID
	}
	in.ByOwner = id.Owner
	in.ManagedBy = authz.Manager(id, n.ID)
	p, cfg, err := c.svc.AddPeer(r.Context(), id.Actor, n.ID, in)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	applied, applyErr := c.apply(r.Context())
	writeJSON(w, 201, map[string]any{"peer": p, "client_config": cfg, "applied": applied, "apply_error": applyErr})
}

func (c *Control) getPeer(w http.ResponseWriter, r *http.Request) {
	p, _, ok := c.peer(w, r, authz.ReadNetwork, "peer.read")
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"peer": p})
}

func (c *Control) changeState(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		need := authz.WritePeers
		if action == domain.ActionRevoke {
			need = authz.RemovePeers
		}
		p, id, ok := c.peer(w, r, need, "peer."+action)
		if !ok {
			return
		}
		if action == domain.ActionRevoke {
			if d := authz.CanRemove(id, p.ID); d != authz.Allow {
				c.deny(w, r, id, d, "peer "+p.ID, "peer."+action, p.NetworkID, p.ID)
				return
			}
		}
		if action != domain.ActionRevoke {
			// An owner's device and a suspension an owner decided are the owner's to change,
			// another administrator's device that administrator's.
			ownerOnly := p.OwnerDevice || (action == domain.ActionResume && p.SuspendedByOwner)
			if d := authz.CanTouch(id, p.NetworkID, ownerOnly, p.ManagedBy); d != authz.Allow {
				c.deny(w, r, id, d, "peer "+p.ID, "peer."+action, p.NetworkID, p.ID)
				return
			}
		}
		p, err := c.svc.ChangePeerState(r.Context(), id.Actor, p.NetworkID, p.ID, action, id.Owner)
		if err != nil {
			c.fail(w, r, err)
			return
		}
		// The store already says what must happen; the engine follows now, and the background
		// loop keeps retrying if it fails.
		applied, applyErr := c.apply(r.Context())
		writeJSON(w, 200, map[string]any{"peer": p, "applied": applied, "apply_error": applyErr})
	}
}

// apply runs a reconciliation pass and reports whether the engine now matches the store. The
// change is already stored, so the pass goes on even if the caller goes away.
func (c *Control) apply(ctx context.Context) (bool, string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ApplyTimeout)
	defer cancel()
	if err := c.rec.Sync(ctx); err != nil {
		c.rec.Trigger()
		return false, err.Error()
	}
	return true, ""
}

// PeerStatsResponse is the body of GET /v1/peers/{id}/stats.
type PeerStatsResponse struct {
	PeerID        string     `json:"peer_id"`
	Running       bool       `json:"running"`
	Endpoint      string     `json:"endpoint,omitempty"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	RxBytes       uint64     `json:"rx_bytes"`
	TxBytes       uint64     `json:"tx_bytes"`
}

func (c *Control) peerStats(w http.ResponseWriter, r *http.Request) {
	p, _, ok := c.peer(w, r, authz.ReadNetwork, "peer.stats")
	if !ok {
		return
	}
	resp := PeerStatsResponse{PeerID: p.ID}
	stats, err := c.rec.Stats(p.NetworkID)
	if err != nil {
		writeJSON(w, 200, resp)
		return
	}
	key, _ := wgengine.ParsePublicKey(p.PublicKey)
	for _, s := range stats {
		if s.PublicKey == key {
			resp.Running, resp.Endpoint, resp.RxBytes, resp.TxBytes = true, s.Endpoint, s.RxBytes, s.TxBytes
			if !s.LastHandshake.IsZero() {
				t := s.LastHandshake
				resp.LastHandshake = &t
			}
		}
	}
	writeJSON(w, 200, resp)
}

// audit returns the events of the networks the caller may audit; owners also see the events
// that belong to no network (tokens). ?network_id= narrows to one network, ?outcome= to "ok",
// "refused" or "failed"; ?before=<id> returns the events older than that one.
func (c *Control) audit(w http.ResponseWriter, r *http.Request) {
	id, ok := c.ident(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	var before int64
	if v := r.URL.Query().Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeJSON(w, 400, errBody("before must be the id of an event"))
			return
		}
		before = n
	}
	outcome := r.URL.Query().Get("outcome")
	switch outcome {
	case "", "ok", "refused", "failed":
	default:
		writeJSON(w, 400, errBody("outcome must be ok, refused or failed"))
		return
	}
	all, nets := authz.Visible(id, authz.ReadAudit)
	f := domain.AuditFilter{All: all, Networks: nets, Limit: limit, Before: before, Outcome: outcome}
	if only := r.URL.Query().Get("network_id"); only != "" {
		if d := authz.Can(id, only, authz.ReadAudit); d != authz.Allow {
			c.deny(w, r, id, d, "network "+only, "audit.read", "", "")
			return
		}
		f = domain.AuditFilter{Networks: []string{only}, Limit: limit, Before: before, Outcome: outcome}
	}
	ev, err := c.svc.AuditLog(r.Context(), f)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"events": ev})
}

func (c *Control) listTokens(w http.ResponseWriter, r *http.Request) {
	id, ok := c.ident(w, r)
	if !ok {
		return
	}
	ts, err := c.svc.ListTokens(r.Context())
	if err != nil {
		c.fail(w, r, err)
		return
	}
	out := []domain.Token{}
	for _, t := range ts {
		if authz.CanSeeToken(id, t.ID, t.Owner, t.Grants) {
			out = append(out, t)
		}
	}
	writeJSON(w, 200, map[string]any{"tokens": out})
}

func (c *Control) createToken(w http.ResponseWriter, r *http.Request) {
	id, ok := c.ident(w, r)
	if !ok {
		return
	}
	var in domain.NewToken
	if !decode(w, r, &in) {
		return
	}
	grants := map[string]authz.Role{}
	for n, role := range in.Grants {
		pr, err := authz.ParseRole(role)
		if err != nil {
			writeJSON(w, 400, errBody("grants: "+err.Error()))
			return
		}
		grants[n] = pr
	}
	if !id.Owner {
		// Network by network, so a network the caller cannot see answers exactly like one
		// that does not exist.
		for _, n := range domain.SortedNetworks(grants) {
			if d := authz.Can(id, n, authz.GrantAccess); d == authz.Hidden {
				c.deny(w, r, id, d, "network "+n, "token.create", n, "")
				return
			}
		}
		c.deny(w, r, id, authz.Forbidden, "", "token.create", "", "")
		return
	}
	t, secret, err := c.svc.CreateToken(r.Context(), id.Actor, in, id.ExpiresAt)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"token": t, "secret": secret,
		"note": "the secret is shown only now: store it in the Keychain; wtd keeps only its hash"})
}

func (c *Control) revokeToken(w http.ResponseWriter, r *http.Request) {
	id, ok := c.ident(w, r)
	if !ok {
		return
	}
	t, err := c.svc.GetToken(r.Context(), r.PathValue("id"))
	if err != nil {
		c.fail(w, r, err)
		return
	}
	if !authz.CanRevokeToken(id, t.ID) {
		d := authz.Hidden
		if authz.CanSeeToken(id, t.ID, t.Owner, t.Grants) {
			d = authz.Forbidden
		}
		c.deny(w, r, id, d, "token "+t.ID, "token.revoke", "", "")
		return
	}
	t, err = c.svc.RevokeToken(r.Context(), id.Actor, t.ID)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"token": t})
}

// --- access requests (6.4) ---------------------------------------------------------------------

// request loads an access request the caller may act on, or answers.
func (c *Control) request(w http.ResponseWriter, r *http.Request, a authz.Action, action string) (domain.AccessRequest, authz.Identity, bool) {
	id, ok := c.ident(w, r)
	if !ok {
		return domain.AccessRequest{}, id, false
	}
	rid := r.PathValue("id")
	ar, err := c.svc.GetAccessRequest(r.Context(), rid)
	if err != nil {
		c.fail(w, r, err)
		return ar, id, false
	}
	if d := authz.Can(id, ar.NetworkID, a); d != authz.Allow {
		c.deny(w, r, id, d, "access request "+rid, action, ar.NetworkID, "")
		return ar, id, false
	}
	return ar, id, true
}

func (c *Control) listRequests(w http.ResponseWriter, r *http.Request) {
	n, _, ok := c.network(w, r, authz.ReadNetwork, "access_request.list")
	if !ok {
		return
	}
	rs, err := c.svc.ListAccessRequests(r.Context(), n.ID)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"access_requests": rs})
}

// createRequest registers what a device sent. The answer never contains the fingerprint: the
// administrator must type the one the requester reads from its own screen.
func (c *Control) createRequest(w http.ResponseWriter, r *http.Request) {
	n, id, ok := c.network(w, r, authz.WritePeers, "access_request.create")
	if !ok {
		return
	}
	var in domain.NewAccessRequest
	if !decode(w, r, &in) {
		return
	}
	ar, err := c.svc.CreateAccessRequest(r.Context(), id.Actor, n.ID, in)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"access_request": ar,
		"next": "ask the person who sent the request to read the fingerprint shown on their device, by voice or in person, and send it to /confirm"})
}

func (c *Control) getRequest(w http.ResponseWriter, r *http.Request) {
	ar, _, ok := c.request(w, r, authz.ReadNetwork, "access_request.read")
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"access_request": ar})
}

// ConfirmBody is the body of POST /v1/access-requests/{id}/confirm.
type ConfirmBody struct {
	// Fingerprint as read aloud by the requester, e.g. "7KQ2-M9XD-3HNP".
	Fingerprint string `json:"fingerprint"`
	// PersonName makes the device belong to a new person, PersonID to an existing one (T8); the
	// joining device then receives a member token. Admin makes it another administrator of the
	// network, with an admin token bound to the device; it takes the right to manage tokens.
	// All empty: the confirming administrator's own device, which gets no token.
	PersonName string `json:"person_name,omitempty"`
	PersonID   string `json:"person_id,omitempty"`
	Admin      bool   `json:"admin,omitempty"`
}

func (c *Control) confirmRequest(w http.ResponseWriter, r *http.Request) {
	ar, id, ok := c.request(w, r, authz.WritePeers, "access_request.confirm")
	if !ok {
		return
	}
	var in ConfirmBody
	if !decode(w, r, &in) {
		return
	}
	if in.Admin {
		// Confirming a device takes less than making an administrator, which only an owner does.
		if d := authz.Can(id, ar.NetworkID, authz.GrantAccess); d != authz.Allow {
			c.deny(w, r, id, d, "access request "+ar.ID, "token.create", ar.NetworkID, "")
			return
		}
	}
	got, p, cfg, issued, err := c.svc.ConfirmAccessRequest(r.Context(), id.Actor, ar.NetworkID, ar.ID, in.Fingerprint,
		domain.PersonChoice{NewName: in.PersonName, ID: in.PersonID, Admin: in.Admin, AdminNotAfter: id.ExpiresAt, ByOwner: id.Owner, ManagedBy: authz.Manager(id, ar.NetworkID)})
	if err != nil {
		if domain.IsKind(err, domain.KindState) && got.ID != "" {
			// A wrong fingerprint: say so, and show how many attempts are left.
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "access_request": got})
			return
		}
		c.fail(w, r, err)
		return
	}
	applied, applyErr := c.apply(r.Context())
	resp := map[string]any{"access_request": got, "peer": p, "client_config": cfg, "applied": applied, "apply_error": applyErr}
	if issued.Member != nil {
		resp["member"] = issued.Member
	}
	if issued.Admin != nil {
		resp["admin"] = issued.Admin
	}
	writeJSON(w, 201, resp)
}

func (c *Control) rejectRequest(w http.ResponseWriter, r *http.Request) {
	ar, id, ok := c.request(w, r, authz.WritePeers, "access_request.reject")
	if !ok {
		return
	}
	got, err := c.svc.RejectAccessRequest(r.Context(), id.Actor, ar.NetworkID, ar.ID)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"access_request": got})
}

// --- access policy (T4) -------------------------------------------------------------------------

// NetworkPatch is the body of PATCH /v1/networks/{id}. Access replaces the whole policy.
type NetworkPatch struct {
	Access *domain.NetworkAccess `json:"access"`
	// EndpointHost is the address devices use to reach the server (host name or IP, no port).
	EndpointHost *string `json:"endpoint_host"`
	// ListenPort is the UDP port WireGuard listens on. Devices already set up keep the old one
	// until they fetch their configuration again, and the container must publish the new one.
	ListenPort *int `json:"listen_port"`
}

func (c *Control) patchNetwork(w http.ResponseWriter, r *http.Request) {
	n, id, ok := c.network(w, r, authz.ConfigureNetwork, "network.access")
	if !ok {
		return
	}
	var in NetworkPatch
	if !decode(w, r, &in) {
		return
	}
	if in.Access == nil && in.EndpointHost == nil && in.ListenPort == nil {
		writeJSON(w, 400, errBody("nothing to change: send {\"access\": {...}}, {\"endpoint_host\": \"...\"} or {\"listen_port\": n}"))
		return
	}
	var err error
	if in.EndpointHost != nil {
		if n, err = c.svc.UpdateNetworkEndpoint(r.Context(), id.Actor, n.ID, *in.EndpointHost); err != nil {
			c.fail(w, r, err)
			return
		}
	}
	if in.ListenPort != nil {
		if n, err = c.svc.UpdateNetworkPort(r.Context(), id.Actor, n.ID, *in.ListenPort); err != nil {
			c.fail(w, r, err)
			return
		}
	}
	if in.Access != nil {
		if n, err = c.svc.UpdateNetworkAccess(r.Context(), id.Actor, n.ID, *in.Access); err != nil {
			c.fail(w, r, err)
			return
		}
	}
	if in.Access == nil && in.ListenPort == nil {
		writeJSON(w, 200, map[string]any{"network": n})
		return
	}
	applied, applyErr := c.apply(r.Context())
	writeJSON(w, 200, map[string]any{"network": n, "applied": applied, "apply_error": applyErr,
		"note": "clients keep their old endpoint and allowed IPs until they fetch GET /v1/peers/{id}/config again"})
}

// PeerPatch is the body of PATCH /v1/peers/{id}. Access replaces all overrides; a null field
// follows the network.
type PeerPatch struct {
	Access *domain.PeerAccess `json:"access"`
}

func (c *Control) patchPeer(w http.ResponseWriter, r *http.Request) {
	p, id, ok := c.peer(w, r, authz.ManageNetwork, "peer.access")
	if !ok {
		return
	}
	if d := authz.CanTouch(id, p.NetworkID, p.OwnerDevice, p.ManagedBy); d != authz.Allow {
		c.deny(w, r, id, d, "peer "+p.ID, "peer.access", p.NetworkID, p.ID)
		return
	}
	var in PeerPatch
	if !decode(w, r, &in) {
		return
	}
	if in.Access == nil {
		writeJSON(w, 400, errBody("nothing to change: send {\"access\": {...}}"))
		return
	}
	p, err := c.svc.UpdatePeerAccess(r.Context(), id.Actor, p.NetworkID, p.ID, *in.Access)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	cfg, _ := c.svc.PeerConfig(r.Context(), p.NetworkID, p.ID)
	applied, applyErr := c.apply(r.Context())
	writeJSON(w, 200, map[string]any{"peer": p, "client_config": cfg, "applied": applied, "apply_error": applyErr})
}

func (c *Control) peerConfig(w http.ResponseWriter, r *http.Request) {
	p, _, ok := c.peer(w, r, authz.ReadNetwork, "peer.config")
	if !ok {
		return
	}
	cfg, err := c.svc.PeerConfig(r.Context(), p.NetworkID, p.ID)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_config": cfg})
}

// listPersons returns the persons owning devices of the network (its administrators only).
func (c *Control) listPersons(w http.ResponseWriter, r *http.Request) {
	n, _, ok := c.network(w, r, authz.ManageNetwork, "person.list")
	if !ok {
		return
	}
	ps, err := c.svc.ListPersons(r.Context(), n.ID)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"persons": ps})
}

// disablePerson revokes a person's tokens and devices: only an owner does.
func (c *Control) disablePerson(w http.ResponseWriter, r *http.Request) {
	id, ok := c.ident(w, r)
	if !ok {
		return
	}
	pid := r.PathValue("id")
	if _, err := c.svc.GetPerson(r.Context(), pid); err != nil {
		c.fail(w, r, err)
		return
	}
	nets, err := c.svc.PersonNetworks(r.Context(), pid)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	if !id.Owner {
		// Hidden unless the caller sees every network where the person has devices.
		d := authz.Forbidden
		for _, n := range nets {
			if got := authz.Can(id, n, authz.RemovePeers); got == authz.Hidden {
				d = authz.Hidden
			}
		}
		c.deny(w, r, id, d, "person "+pid, "person.disable", "", "")
		return
	}
	p, err := c.svc.DisablePerson(r.Context(), id.Actor, pid)
	if err != nil {
		c.fail(w, r, err)
		return
	}
	applied, applyErr := c.apply(r.Context())
	writeJSON(w, 200, map[string]any{"person": p, "applied": applied, "apply_error": applyErr})
}
