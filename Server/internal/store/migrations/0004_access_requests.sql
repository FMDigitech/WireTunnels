-- Copyright (C) the wtd authors (see AUTHORS)
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Stage T3: assisted access requests (PROGETTO-WTD.md 6.4). A request holds the public key a
-- device sent through any channel; the peer exists only after the administrator confirms the
-- fingerprint read aloud by the requester. The fingerprint is derived, never stored.

CREATE TABLE access_requests (
  id           TEXT PRIMARY KEY,                -- UUID v4
  network_id   TEXT NOT NULL REFERENCES networks(id),
  name         TEXT NOT NULL,                   -- device name proposed by the requester
  public_key   TEXT NOT NULL,                   -- base64
  note         TEXT NOT NULL DEFAULT '',
  state        TEXT NOT NULL CHECK (state IN ('pending', 'confirmed', 'rejected', 'expired')),
  attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0), -- wrong fingerprints typed
  created_by   TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  expires_at   TEXT NOT NULL,
  decided_by   TEXT,
  decided_at   TEXT,
  peer_id      TEXT REFERENCES peers(id)        -- set when confirmed
) STRICT;
CREATE INDEX access_requests_network ON access_requests(network_id, created_at);
-- One pending request per key, across networks.
CREATE UNIQUE INDEX access_requests_pending_key ON access_requests(public_key) WHERE state = 'pending';

-- Only a pending request changes; once decided it stays as it is.
CREATE TRIGGER access_requests_decided_is_final BEFORE UPDATE ON access_requests
WHEN OLD.state != 'pending'
BEGIN SELECT RAISE(ABORT, 'a decided access request cannot change'); END;
