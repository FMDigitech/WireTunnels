-- Copyright (C) the wtd authors (see AUTHORS)
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Stage T4: what peers can reach through the server (PROGETTO-WTD.md 7, threat M12). The
-- network holds the defaults, a peer can override each of them. Everything else is denied.

ALTER TABLE networks ADD COLUMN internet INTEGER NOT NULL DEFAULT 0 CHECK (internet IN (0, 1));
ALTER TABLE networks ADD COLUMN lan INTEGER NOT NULL DEFAULT 0 CHECK (lan IN (0, 1));
ALTER TABLE networks ADD COLUMN lan_prefixes TEXT NOT NULL DEFAULT '[]';  -- JSON array of IPv4 CIDRs
ALTER TABLE networks ADD COLUMN lan_nat INTEGER NOT NULL DEFAULT 1 CHECK (lan_nat IN (0, 1));
ALTER TABLE networks ADD COLUMN peer_to_peer INTEGER NOT NULL DEFAULT 0 CHECK (peer_to_peer IN (0, 1));

-- NULL: follow the network.
ALTER TABLE peers ADD COLUMN internet INTEGER CHECK (internet IN (0, 1));
ALTER TABLE peers ADD COLUMN lan INTEGER CHECK (lan IN (0, 1));
ALTER TABLE peers ADD COLUMN peer_to_peer INTEGER CHECK (peer_to_peer IN (0, 1));
