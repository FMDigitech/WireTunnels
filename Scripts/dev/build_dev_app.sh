#!/bin/sh
# A signed build of WireTunnels with the developer control (WireTunnels/Dev/DevControl.swift),
# for testing only. Never ship it: Scripts/check_release_build.sh refuses it.
#
#   sh Scripts/dev/build_dev_app.sh          -> build/dev/WireTunnels.app
set -eu
cd "$(dirname "$0")/../.."
out="$PWD/build/dev"
rm -rf "$out/WireTunnels.app"
mkdir -p "$out"
xcodebuild -project WireTunnels.xcodeproj -scheme WireTunnels -configuration Release \
	-derivedDataPath "$out/derived" -destination 'generic/platform=macOS' \
	OTHER_SWIFT_FLAGS='$(inherited) -D WT_DEV_CONTROL' build >"$out/build.log" 2>&1 || {
	grep -E 'error:|BUILD FAILED' "$out/build.log" | head -20 >&2
	exit 1
}
cp -R "$out/derived/Build/Products/Release/WireTunnels.app" "$out/"
codesign --verify --deep --strict "$out/WireTunnels.app"
echo "built $out/WireTunnels.app ($(lipo -archs "$out/WireTunnels.app/Contents/MacOS/WireTunnels"))"
echo "On each test Mac: quit WireTunnels, copy it to /Applications, then:"
echo "  touch ~/Library/Application\\ Support/WireTunnels/dev-control.enabled && open /Applications/WireTunnels.app"
