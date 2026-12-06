-- Copyright (C) the wtd authors (see AUTHORS)
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A member token issued for an existing person by someone who is not an owner acts for that
-- person except on removal: it may revoke only its own device.
ALTER TABLE api_tokens ADD COLUMN own_device_only INTEGER NOT NULL DEFAULT 0 CHECK (own_device_only IN (0, 1));
