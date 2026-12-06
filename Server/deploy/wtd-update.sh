#!/bin/sh
# Copyright (C) the wtd authors (see AUTHORS)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Update wtd to a new image, with automatic rollback.
#   ./wtd-update.sh <new image>          e.g. ghcr.io/<org>/wtd@sha256:...
# Run it in the directory that holds compose.yaml, .env and wtd-verify.sh. The WireTunnels app performs the
# same steps over SSH; this script is the reference and the manual way.
#
#  1. check the new image's signature with wtd-verify.sh and pull it (before touching anything);
#  2. stop wtd and write a verified backup with the CURRENT image (it knows the current schema);
#  3. start the new image and wait until it reports healthy;
#  4. if it does not within WTD_UPDATE_TIMEOUT seconds: keep its logs, stop it, restore the
#     backup with the old image (the new one may already have migrated the store, which the old
#     one would refuse), start the old image again and wait for it to be healthy.
#
# Exit codes: 0 updated; 2 the new image failed and wtd is back on the old one; 1 anything else
# (wtd may be stopped: the message says what to do).
set -eu
cd "$(dirname "$0")"

NEW=${1:?usage: wtd-update.sh <new image>}
TIMEOUT=${WTD_UPDATE_TIMEOUT:-90}
CFG=/etc/wtd/wtd.json
KEEP=3
STAMP=$(date -u +%Y%m%dT%H%M%SZ)

say() { echo "wtd-update: $*"; }
fail() { say "$*"; exit 1; }

[ -f compose.yaml ] && [ -f .env ] && [ -f wtd-verify.sh ] || fail "compose.yaml, .env and wtd-verify.sh must be in $(pwd)"
OLD=$(sed -n 's/^WTD_IMAGE=//p' .env | tail -1)
[ -n "$OLD" ] || fail "WTD_IMAGE is not set in .env"
[ "$OLD" != "$NEW" ] || { say "already on $NEW"; exit 0; }
NEW=$(sh ./wtd-verify.sh "$NEW") || fail "the new image was not verified; nothing changed"
[ "$OLD" != "$NEW" ] || { say "already on $NEW"; exit 0; }

set_image() { # rewrite .env atomically with WTD_IMAGE=$1
	{ grep -v '^WTD_IMAGE=' .env || true; echo "WTD_IMAGE=$1"; } > .env.tmp
	chmod 600 .env.tmp && mv .env.tmp .env
}

healthy() { # wait until the running container answers healthy; prints the health line
	end=$(( $(date +%s) + TIMEOUT ))
	while [ "$(date +%s)" -lt "$end" ]; do
		if line=$(docker compose exec -T wtd wtd healthcheck -config $CFG 2>/dev/null); then
			echo "$line"
			return 0
		fi
		sleep 2
	done
	return 1
}

say "current image: $OLD"
say "new image:     $NEW"
docker image inspect "$NEW" >/dev/null 2>&1 || docker pull "$NEW" >/dev/null || fail "cannot pull $NEW; nothing changed"

say "stopping wtd and writing a backup with the current image"
docker compose stop wtd >/dev/null
BACKUP=$(docker compose run --rm -T --no-deps wtd backup -config $CFG -name pre-update -keep $KEEP 2>/dev/null | tail -1)
case "$BACKUP" in
	/var/lib/wtd/backups/pre-update-*.db) say "backup: $BACKUP" ;;
	*) docker compose up -d wtd >/dev/null 2>&1 || true
	   fail "the backup failed, update cancelled; wtd restarted on $OLD" ;;
esac

set_image "$NEW"
say "starting $NEW"
if docker compose up -d wtd >/dev/null 2>&1 && line=$(healthy); then
	say "updated: $line"
	echo "$STAMP updated $OLD -> $NEW ($line)" >> update-history.log
	exit 0
fi

say "the new image is not healthy after ${TIMEOUT}s: rolling back"
docker compose logs --no-color --tail 200 wtd > "update-failed-$STAMP.log" 2>&1 || true
docker compose stop wtd >/dev/null 2>&1 || true
set_image "$OLD"
if ! docker compose run --rm -T --no-deps wtd restore -config $CFG -from "$BACKUP" >/dev/null 2>"restore-$STAMP.log"; then
	fail "ROLLBACK FAILED: restoring $BACKUP did not work (see restore-$STAMP.log); wtd is stopped. The backup and the replaced store are in the wtd-data volume under backups/"
fi
docker compose up -d wtd >/dev/null 2>&1 || fail "ROLLBACK FAILED: $OLD does not start; wtd is stopped"
if line=$(healthy); then
	say "rolled back to $OLD: $line (logs of the failed version in update-failed-$STAMP.log)"
	echo "$STAMP FAILED $OLD -> $NEW, rolled back ($line)" >> update-history.log
	exit 2
fi
fail "ROLLBACK FAILED: $OLD is running but not healthy; see docker compose logs wtd"
