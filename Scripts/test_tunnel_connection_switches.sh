#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ROW="$ROOT_DIR/WireTunnels/Views/Dashboard/TunnelRowView.swift"
DETAIL="$ROOT_DIR/WireTunnels/Views/Dashboard/TunnelDetailView.swift"
MENU="$ROOT_DIR/WireTunnels/Views/MenuBar/MenuBarView.swift"

# Dashboard rows: a switch driven by the shared connection binding.
grep -q 'Toggle(isOn: connectionBinding)' "$ROW" ||
    { echo "Dashboard tunnel rows must use a connection switch" >&2; exit 1; }
grep -q '\.toggleStyle(\.switch)' "$ROW" ||
    { echo "Dashboard row connection control must use switch styling" >&2; exit 1; }

# Dashboard detail (redesigned dashboard): one prominent Connect/Disconnect
# button, on the same binding as the rows, with the tunnel name for VoiceOver.
grep -q 'connectionBinding\.wrappedValue = !live\.isActive' "$DETAIL" ||
    { echo "Dashboard tunnel details must toggle the connection through connectionBinding" >&2; exit 1; }
grep -Fq 'Text(live.isActive ? "Disconnect" : "Connect")' "$DETAIL" ||
    { echo "Dashboard tunnel details must offer a Connect/Disconnect button" >&2; exit 1; }
grep -Fq '.accessibilityLabel("\(live.isActive ? "Disconnect" : "Connect") \(live.name)")' "$DETAIL" ||
    { echo "The detail connection button must name the tunnel for accessibility" >&2; exit 1; }

# Menu bar: still switches.
test "$(grep -c 'Toggle(isOn:' "$MENU")" -ge 2 ||
    { echo "Menu-bar tunnel rows must use connection switches" >&2; exit 1; }
grep -q '\.toggleStyle(\.switch)' "$MENU" ||
    { echo "Menu-bar connection controls must use switch styling" >&2; exit 1; }

# Per-tunnel text buttons are still banned in the menu bar, where space is tight.
if grep -Fq 'Button(isActive ? "Disconnect" : "Connect")' "$MENU" ||
    grep -Fq 'Button("Disconnect", action: action)' "$MENU"; then
    echo "Menu-bar tunnel rows must use switches, not Connect/Disconnect buttons" >&2
    exit 1
fi

echo "Tunnel connection switch checks passed"
