#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DASHBOARD="$ROOT_DIR/WireTunnels/Views/Dashboard/MainDashboardView.swift"
SIDEBAR="$ROOT_DIR/WireTunnels/Models/SidebarItem.swift"

grep -q 'var usesTunnelDetail: Bool' "$SIDEBAR" ||
    { echo "Sidebar sections must classify tunnel-detail usage" >&2; exit 1; }
grep -q 'case \.all, \.active, \.shared, \.favorites:' "$SIDEBAR" ||
    { echo "Tunnel sections must retain the detail column" >&2; exit 1; }
grep -q 'case \.multiHop, \.profiles, \.doctor, \.server, \.mesh, \.devTools, \.ports, \.thisNetwork, \.machines, \.warnings, \.settings, \.log:' "$SIDEBAR" ||
    { echo "Global sections must omit the detail column" >&2; exit 1; }
test "$(grep -c 'NavigationSplitView {' "$DASHBOARD")" -eq 1 ||
    { echo "Dashboard must keep one persistent navigation split view" >&2; exit 1; }
grep -q 'private var tunnelWorkspace: some View' "$DASHBOARD" ||
    { echo "Tunnel workspace must remain alive across section changes" >&2; exit 1; }
grep -q 'MasterDetail(' "$DASHBOARD" ||
    { echo "Tunnel list and detail must use the persistent master-detail split" >&2; exit 1; }
grep -q '@State private var tunnelFilter: SidebarItem = \.all' "$DASHBOARD" ||
    { echo "The last tunnel filter must survive global section changes" >&2; exit 1; }
grep -q '\.opacity(selection\.usesTunnelDetail ? 1 : 0)' "$DASHBOARD" ||
    { echo "Global sections must hide, not destroy, the tunnel workspace" >&2; exit 1; }

echo "Adaptive dashboard layout checks passed"
