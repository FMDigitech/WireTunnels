// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"syscall"
	"testing"

	"wtd/internal/secrets"
)

// Devices and suspensions made before migration 7 are classified from what the store knows,
// protecting them when in doubt.
func TestOwnerDevicesBackfill(t *testing.T) {
	ctx := context.Background()
	syscall.Umask(0o077)
	key := make([]byte, 32)
	rand.Read(key)
	st, err := Create(ctx, filepath.Join(t.TempDir(), "wtd.db"), secrets.NewSecret(key))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(q string) {
		t.Helper()
		if _, err := st.DB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	// Back to schema 6, in this temporary store.
	for _, column := range []string{"owner_device", "suspended_by_owner", "managed_by"} {
		exec(`ALTER TABLE peers DROP COLUMN ` + column)
	}
	exec(`PRAGMA foreign_keys = OFF`)

	const ownerToken, adminToken = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"
	for id, owner := range map[string]string{ownerToken: "1", adminToken: "0"} {
		exec(`INSERT INTO api_tokens (id, name, token_hash, owner, created_by, created_at, expires_at)
			VALUES ('` + id + `', 'n', '` + id + `', ` + owner + `, 'x', 'x', 'x')`)
	}
	exec(`INSERT INTO api_token_grants (token_id, network_id, role) VALUES ('` + adminToken + `', 'n', 'admin')`)
	peer := func(id, state, person, creator, suspender string) {
		t.Helper()
		exec(`INSERT INTO peers (id, network_id, name, public_key, address, state, created_at, updated_at, person_id)
			VALUES ('` + id + `', 'n', 'x', '` + id + `', '` + id + `', '` + state + `', 'x', 'x', nullif('` + person + `', ''))`)
		for action, actor := range map[string]string{"peer.create": creator, "peer.suspend": suspender} {
			if actor != "" {
				exec(`INSERT INTO audit_events (at, actor, action, peer_id, outcome, detail)
					VALUES ('x', '` + actor + `', '` + action + `', '` + id + `', 'ok', '{}')`)
			}
		}
	}
	byOwner, byAdmin := "token "+ownerToken+" (o) via peer p", "token "+adminToken+" (a) via peer p"
	peer("setup", "active", "", "control-socket uid=0", "")
	peer("owners", "active", "", byOwner, "")
	peer("unknown", "active", "", "", "")
	peer("admins", "active", "", byAdmin, "")
	peer("persons", "active", "someone", byOwner, "")
	peer("invited", "active", "", byOwner, "")
	exec(`UPDATE api_tokens SET peer_id = 'invited' WHERE id = '` + adminToken + `'`)
	peer("held-by-owner", "suspended", "someone", byOwner, byOwner)
	peer("held-by-admin", "suspended", "someone", byOwner, byAdmin)
	peer("held-unknown", "suspended", "someone", byOwner, "")

	ms, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx, st.DB, ms[6]); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][2]int{
		"setup": {1, 0}, "owners": {1, 0}, "unknown": {1, 0}, "admins": {0, 0}, "persons": {0, 0}, "invited": {0, 0},
		"held-by-owner": {0, 1}, "held-by-admin": {0, 0}, "held-unknown": {0, 1},
	} {
		var got [2]int
		if err := st.DB.QueryRowContext(ctx, `SELECT owner_device, suspended_by_owner FROM peers WHERE id = ?`, id).Scan(&got[0], &got[1]); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: owner_device, suspended_by_owner = %v, want %v", id, got, want)
		}
	}
	// The administrator's token is bound to "invited": its own Mac and what it added are its.
	for id, want := range map[string]string{"invited": "invited", "admins": "invited", "owners": "", "persons": ""} {
		var got string
		if err := st.DB.QueryRowContext(ctx, `SELECT managed_by FROM peers WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: managed_by = %q, want %q", id, got, want)
		}
	}
}
