-- Copyright (C) the wtd authors (see AUTHORS)
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- What only an owner may touch: its devices, and the suspensions it decides. And whose a
-- device is among administrators (managed_by): no other administrator touches it.
ALTER TABLE peers ADD COLUMN owner_device INTEGER NOT NULL DEFAULT 0 CHECK (owner_device IN (0, 1));
ALTER TABLE peers ADD COLUMN suspended_by_owner INTEGER NOT NULL DEFAULT 0 CHECK (suspended_by_owner IN (0, 1));
ALTER TABLE peers ADD COLUMN managed_by TEXT NOT NULL DEFAULT '';

-- An invited administrator's Mac is its own; what an administrator added for no person is that
-- administrator's (named by the device its token is bound to, otherwise by the token).
UPDATE peers SET managed_by = id
WHERE person_id IS NULL
  AND EXISTS (SELECT 1 FROM api_tokens t JOIN api_token_grants g ON g.token_id = t.id
              WHERE t.peer_id = peers.id AND t.person_id IS NULL AND g.role = 'admin');
UPDATE peers SET managed_by = coalesce((
    SELECT coalesce(t.peer_id, t.id) FROM audit_events e
    JOIN api_tokens t ON t.id = substr(e.actor, 7, 36)
    JOIN api_token_grants g ON g.token_id = t.id AND g.role = 'admin'
    WHERE e.peer_id = peers.id AND e.outcome = 'ok' AND e.actor LIKE 'token %'
      AND e.action IN ('peer.create', 'access_request.confirm') LIMIT 1), '')
WHERE person_id IS NULL AND managed_by = '';

-- Devices made before this: an owner's unless it is a person's, an invited administrator's, or
-- the log shows that a token without owner rights added it. When in doubt, protected.
UPDATE peers SET owner_device = 1
WHERE person_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM api_tokens t WHERE t.peer_id = peers.id)
  AND NOT EXISTS (SELECT 1 FROM audit_events e JOIN api_tokens t ON t.id = substr(e.actor, 7, 36)
                  WHERE e.peer_id = peers.id AND e.outcome = 'ok' AND t.owner = 0 AND e.actor LIKE 'token %'
                    AND e.action IN ('peer.create', 'access_request.confirm'));

-- Suspensions in force: an owner's unless the last one in the log is by a token without owner
-- rights.
UPDATE peers SET suspended_by_owner = 1
WHERE state = 'suspended'
  AND coalesce((SELECT t.owner FROM audit_events e LEFT JOIN api_tokens t
                  ON e.actor LIKE 'token %' AND t.id = substr(e.actor, 7, 36)
                WHERE e.peer_id = peers.id AND e.action = 'peer.suspend' AND e.outcome = 'ok'
                ORDER BY e.id DESC LIMIT 1), 1) = 1;
