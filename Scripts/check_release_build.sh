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
# An app that expects another helper version replaces its own helper at every launch (#54).
bash "$(dirname "$0")/test_helper_version_alignment.sh" || { echo "REFUSED: the app and the helper disagree on the helper version" >&2; exit 1; }
expected=$(sed -n 's/.*expectedHelperVersion = "\([^"]*\)".*/\1/p' "$(dirname "$0")/../WireTunnels/Services/WireGuardCommandService.swift")
grep -qa "<string>$expected</string>" "$app/Contents/Library/LaunchDaemons/com.fmdigitech.WireTunnels.helper" ||
	{ echo "REFUSED: the helper in $app is not version $expected" >&2; exit 1; }
