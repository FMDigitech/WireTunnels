-- Copyright (C) the wtd authors (see AUTHORS)
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Stage T8: simple users (PROGETTO-WTD.md, D4). A person owns devices; a member token belongs to
-- a person, reaches only that person's devices and works only through one of them.

CREATE TABLE persons (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    created_by  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    disabled_at TEXT
) STRICT;

ALTER TABLE peers ADD COLUMN person_id TEXT REFERENCES persons(id);
CREATE INDEX peers_person ON peers(person_id);

-- person_id: the person the token acts for (member tokens). peer_id: the only device the token
-- may be used through; a copied token is useless without that device's private key.
ALTER TABLE api_tokens ADD COLUMN person_id TEXT REFERENCES persons(id);
ALTER TABLE api_tokens ADD COLUMN peer_id TEXT REFERENCES peers(id);

-- The member role. SQLite cannot change a CHECK constraint, so the grants table is rebuilt with
-- the same columns, index and trigger.
CREATE TABLE api_token_grants_new (
  token_id    TEXT NOT NULL REFERENCES api_tokens(id),
  network_id  TEXT NOT NULL REFERENCES networks(id),
  role        TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer', 'member')),
  PRIMARY KEY (token_id, network_id)
) STRICT;
INSERT INTO api_token_grants_new (token_id, network_id, role) SELECT token_id, network_id, role FROM api_token_grants;
DROP TABLE api_token_grants;
ALTER TABLE api_token_grants_new RENAME TO api_token_grants;
CREATE INDEX api_token_grants_network ON api_token_grants(network_id);
CREATE TRIGGER api_token_grants_fixed BEFORE UPDATE ON api_token_grants
BEGIN SELECT RAISE(ABORT, 'token grants cannot change; create a new token'); END;
