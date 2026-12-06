#!/bin/sh
# Refuses an app that carries the developer control. Run it on the app that goes into the DMG:
#   sh Scripts/check_release_build.sh /path/to/WireTunnels.app
set -eu
app=${1:?usage: check_release_build.sh /path/to/WireTunnels.app}
[ -f "$app/Contents/MacOS/WireTunnels" ] || { echo "not a WireTunnels app: $app" >&2; exit 2; }
if grep -rqa 'wiretunnels-dev-control-build' "$app/Contents"; then
	echo "REFUSED: $app contains the developer control (WT_DEV_CONTROL). Do not release it." >&2
	exit 1
fi
echo "ok: no developer control in $app"
