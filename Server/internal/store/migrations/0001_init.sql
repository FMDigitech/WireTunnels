-- Copyright (C) the wtd authors (see AUTHORS)
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Store metadata. Domain tables (networks, peers, users, audit) arrive with the later stages.
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;

INSERT INTO meta (key, value) VALUES
  ('instance_id', lower(hex(randomblob(16)))),
  ('created_at', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
