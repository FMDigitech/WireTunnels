-- Copyright (C) the wtd authors (see AUTHORS)
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Stage T2: API tokens and their per-network grants. Only the SHA-256 of a token is stored;
-- the token itself is shown once, when it is created (PROGETTO-WTD.md 5.4, M2).

CREATE TABLE api_tokens (
  id            TEXT PRIMARY KEY,                -- UUID v4
  name          TEXT NOT NULL,
  token_hash    TEXT NOT NULL UNIQUE,            -- hex SHA-256 of the whole token
  owner         INTEGER NOT NULL CHECK (owner IN (0, 1)), -- 1: every network and the server itself
  created_by    TEXT NOT NULL,                   -- actor, as in the audit log
  created_at    TEXT NOT NULL,
  expires_at    TEXT NOT NULL,                   -- every token expires
  last_used_at  TEXT,
  revoked_at    TEXT
) STRICT;

-- Revocation is final.
CREATE TRIGGER api_tokens_revoked_is_final BEFORE UPDATE OF revoked_at ON api_tokens
WHEN OLD.revoked_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a revoked token stays revoked'); END;

CREATE TABLE api_token_grants (
  token_id    TEXT NOT NULL REFERENCES api_tokens(id),
  network_id  TEXT NOT NULL REFERENCES networks(id),
  role        TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  PRIMARY KEY (token_id, network_id)
) STRICT;
CREATE INDEX api_token_grants_network ON api_token_grants(network_id);

-- Grants never change after creation: a different scope is a different token.
CREATE TRIGGER api_token_grants_fixed BEFORE UPDATE ON api_token_grants
BEGIN SELECT RAISE(ABORT, 'token grants cannot change; create a new token'); END;

CREATE INDEX audit_events_network ON audit_events(network_id, id);
