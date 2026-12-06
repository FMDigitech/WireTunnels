-- Copyright (C) the wtd authors (see AUTHORS)
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Stage T1: networks, peers, key history, address quarantine and an append-only audit log.
-- Private keys are never stored here: the server key of each network is a separate 0600 file.

CREATE TABLE networks (
  id               TEXT PRIMARY KEY,            -- UUID v4
  name             TEXT NOT NULL UNIQUE,
  subnet           TEXT NOT NULL,               -- IPv4 CIDR, e.g. 10.66.0.0/24
  server_address   TEXT NOT NULL,               -- first usable address of the subnet
  listen_port      INTEGER NOT NULL UNIQUE CHECK (listen_port BETWEEN 1 AND 65535),
  endpoint_host    TEXT NOT NULL,               -- public host clients connect to
  dns              TEXT NOT NULL DEFAULT '[]',  -- JSON array of IP addresses
  interface_name   TEXT NOT NULL UNIQUE,
  server_public_key TEXT NOT NULL UNIQUE,       -- base64; the private key is in keys/net-<id>.key
  quarantine_hours INTEGER NOT NULL DEFAULT 24 CHECK (quarantine_hours >= 0),
  state            TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active')),
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL
) STRICT;

CREATE TABLE peers (
  id          TEXT PRIMARY KEY,                 -- UUID v4, stable across key rotations
  network_id  TEXT NOT NULL REFERENCES networks(id),
  name        TEXT NOT NULL,
  public_key  TEXT NOT NULL,                    -- current key, base64
  address     TEXT NOT NULL,                    -- IPv4 address inside the subnet
  state       TEXT NOT NULL CHECK (state IN ('active', 'suspended', 'revoked')),
  note        TEXT NOT NULL DEFAULT '',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  revoked_at  TEXT
) STRICT;

-- A public key belongs to at most one live peer across all networks, and an address to at
-- most one live peer in its network. Revoked peers keep their history but free both.
CREATE UNIQUE INDEX peers_live_key ON peers(public_key) WHERE state != 'revoked';
CREATE UNIQUE INDEX peers_live_address ON peers(network_id, address) WHERE state != 'revoked';
CREATE INDEX peers_network ON peers(network_id);

-- Revoked is final.
CREATE TRIGGER peers_revoked_is_final BEFORE UPDATE OF state ON peers
WHEN OLD.state = 'revoked' AND NEW.state != 'revoked'
BEGIN SELECT RAISE(ABORT, 'a revoked peer cannot change state'); END;

CREATE TABLE peer_keys (
  peer_id     TEXT NOT NULL REFERENCES peers(id),
  public_key  TEXT NOT NULL,
  added_at    TEXT NOT NULL,
  retired_at  TEXT,
  PRIMARY KEY (peer_id, public_key)
) STRICT;

-- An address is not reassigned until `until` (M14).
CREATE TABLE address_quarantine (
  network_id  TEXT NOT NULL REFERENCES networks(id),
  address     TEXT NOT NULL,
  until       TEXT NOT NULL,
  PRIMARY KEY (network_id, address)
) STRICT;

-- Append-only: never secrets, never request bodies.
CREATE TABLE audit_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  at          TEXT NOT NULL,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  network_id  TEXT,
  peer_id     TEXT,
  outcome     TEXT NOT NULL CHECK (outcome IN ('ok', 'refused', 'failed')),
  detail      TEXT NOT NULL DEFAULT '{}'
) STRICT;
CREATE INDEX audit_events_at ON audit_events(at);

CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
