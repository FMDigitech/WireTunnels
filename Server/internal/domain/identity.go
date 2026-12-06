// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package domain

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
)

// NetworkIdentity is what ties a network of the store to its private key file.
type NetworkIdentity struct {
	ID, Name, PublicKey string
}

// NetworkKeyFile is the name of a network's private key file in the keys directory.
func NetworkKeyFile(id string) string { return "net-" + id + ".key" }

// NetworkIdentities lists every network of a store or backup.
func NetworkIdentities(ctx context.Context, db *sql.DB) ([]NetworkIdentity, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, name, server_public_key FROM networks ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NetworkIdentity
	for rows.Next() {
		var n NetworkIdentity
		if err := rows.Scan(&n.ID, &n.Name, &n.PublicKey); err != nil {
			return nil, err
		}
		// The id becomes a file name.
		if n.ID == "" || n.ID != filepath.Base(n.ID) {
			return nil, fmt.Errorf("network %q has a bad id", n.Name)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
