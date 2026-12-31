import SwiftUI
import AppKit
import Charts

struct MenuBarView: View {
    @EnvironmentObject var tunnelManager: TunnelManager
    @EnvironmentObject var dashboardNavigation: DashboardNavigation
    @Environment(\.openWindow) var openWindow
    @Environment(\.openSettings) var openSettings

    private var activeTunnels: [Tunnel] {
        tunnelManager.tunnels.filter { $0.isActive }
    }

    private var inactiveTunnels: [Tunnel] {
        tunnelManager.tunnels.filter { !$0.isActive }
    }

    private var hasInactiveFavorites: Bool {
        tunnelManager.favoriteTunnels.contains { !$0.isActive }
    }

    private func isBusy(_ tunnel: Tunnel) -> Bool {
        let status = tunnelManager.connectionStatus(for: tunnel)
        return status == .connecting || (status == .reconnecting && !tunnelManager.canStopReconnect(tunnel))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {

            // Header row with app name and warning badge
            HStack {
                Text("WireTunnels")
                    .font(.headline)
                    .padding(.horizontal, 12)
                    .padding(.top, 8)
                    .padding(.bottom, 4)

                Spacer()

                if !tunnelManager.activeWarnings.isEmpty {
                    HStack(spacing: 4) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.yellow)
                            .font(.caption)
                        Text("\(tunnelManager.activeWarnings.count)")
                            .font(.caption.bold())
                            .foregroundStyle(.yellow)
                    }
                    .padding(.top, 8)
                    .padding(.trailing, 12)
                }
            }

            Divider()
                .padding(.vertical, 2)

            if let notice = MenuBarSetupNotice(
                environment: tunnelManager.environment,
                isInitialized: tunnelManager.isInitialized,
                helperRequiresApproval: tunnelManager.helperRequiresApproval
            ) {
                VStack(alignment: .leading, spacing: 6) {
                    Label(notice.title, systemImage: "exclamationmark.triangle")
                        .font(.callout.weight(.semibold))
                    Text(notice.message)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if notice.showsSettingsButton {
                        Button("Open Settings") { openSetupSettings() }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                Divider()
            }

            ForEach(tunnelManager.tunnels.filter { tunnelManager.connectionStatus(for: $0) != nil }) { tunnel in
                if let status = tunnelManager.connectionStatus(for: tunnel) {
                    HStack(spacing: 8) {
                        Image(systemName: status.systemImage)
                            .foregroundStyle(status == .connectionLost ? Color.red : Color.orange)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(tunnel.name)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text(status.description)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if status == .connectionLost {
                            Button("Retry") {
                                Task { await tunnelManager.connectTunnel(tunnel) }
                            }
                            .buttonStyle(.borderless)
                            .help("Retry connection for \(tunnel.name)")
                            .accessibilityLabel("Retry connection for \(tunnel.name)")
                        }
                        Button("Details") { openDashboard(tunnelID: tunnel.id) }
                        .buttonStyle(.borderless)
                        .help("Open details for \(tunnel.name)")
                        .accessibilityLabel("Open Details for \(tunnel.name)")
                    }
                    .font(.callout)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 4)
                }
            }

            // Connected section
            if !activeTunnels.isEmpty {
                SectionHeader(title: "Connected")

                let showCharts = activeTunnels.count <= 2
                ForEach(activeTunnels) { tunnel in
                    let leaks = tunnelManager.ipFamilyLeaks[tunnel.id] ?? []
                    if showCharts {
                        TunnelMenuRowWithChart(
                            tunnel: tunnel,
                            samples: tunnelManager.trafficHistory[tunnel.id] ?? [],
                            isBusy: isBusy(tunnel),
                            leaks: leaks,
                            reconnectAction: reconnectAction(for: tunnel),
                            detailAction: { openDashboard(tunnelID: tunnel.id) }
                        ) {
                            Task { await tunnelManager.disconnectTunnel(tunnel) }
                        }
                    } else {
                        TunnelMenuRow(
                            tunnel: tunnel,
                            isActive: true,
                            isBusy: isBusy(tunnel),
                            leaks: leaks,
                            reconnectAction: reconnectAction(for: tunnel),
                            detailAction: { openDashboard(tunnelID: tunnel.id) }
                        ) {
                            Task { await tunnelManager.disconnectTunnel(tunnel) }
                        }
                    }
                    ForEach(tunnelManager.ipFamilyLeakWarnings[tunnel.id] ?? [], id: \.self) { leak in
                        IPFamilyLeakNotice(
                            leak: leak,
                            unavailableReason: tunnelManager.ipFamilyLeakFixUnavailableReason(for: tunnel, leak: leak),
                            fixAction: { Task { await tunnelManager.fixIPFamilyLeak(for: tunnel, leak: leak) } },
                            editAction: { openDashboard(tunnelID: tunnel.id) }
                        )
                    }
                }

                Divider()
                    .padding(.vertical, 2)
            }

            // Disconnected section
            if !inactiveTunnels.isEmpty {
                SectionHeader(title: "Disconnected")

                ForEach(inactiveTunnels) { tunnel in
                    TunnelMenuRow(
                        tunnel: tunnel,
                        isActive: false,
                        canConnect: tunnelManager.canConnectTunnels,
                        isBusy: isBusy(tunnel),
                        detailAction: { openDashboard(tunnelID: tunnel.id) }
                    ) {
                        Task { await tunnelManager.connectTunnel(tunnel) }
                    }
                }

                Divider()
                    .padding(.vertical, 2)
            }

            if !tunnelManager.hopChains.isEmpty {
                SectionHeader(title: "Multi-Hop")
                ForEach(tunnelManager.hopChains) { chain in
                    chainRow(chain)
                }
                Divider()
                    .padding(.vertical, 2)
            }

            // Empty state
            if tunnelManager.tunnels.isEmpty {
                Text("No tunnels configured")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)

                Divider()
                    .padding(.vertical, 2)
            }

            // Bulk actions
            if hasInactiveFavorites {
                MenuActionButton(label: "Start Favorites", systemImage: "star.fill") {
                    Task { await tunnelManager.startAllFavorites() }
                }
                .disabled(!tunnelManager.canConnectTunnels)
                .help(tunnelManager.connectionUnavailableReason ?? "Start favorite tunnels")
            }

            if tunnelManager.hasActiveTunnels {
                MenuActionButton(label: "Stop All", systemImage: "stop.circle", role: .destructive) {
                    Task { await tunnelManager.stopAllActive() }
                }
                .disabled(tunnelManager.tunnels.contains { isBusy($0) })
            }

            Divider()
                .padding(.vertical, 2)

            ThisNetworkMenuSection(manager: tunnelManager.network,
                                   activeTunnelNames: activeTunnels.map(\.name),
                                   profileName: tunnelManager.activeNetworkProfileName)

            Divider()
                .padding(.vertical, 2)

            // Navigation actions
            MenuActionButton(label: "Open Dashboard", systemImage: "gauge.with.dots.needle.33percent") {
                openDashboard()
            }

            MenuActionButton(label: "Settings", systemImage: "gear") {
                MenuBarDismissalController.performNavigation {
                    NSApp.activate(ignoringOtherApps: true)
                    openSettings()
                }
            }

            MenuActionButton(label: "Report a Problem", systemImage: "ladybug") {
                MenuBarDismissalController.performNavigation {
                    NSWorkspace.shared.open(FeedbackReport.url(.problem))
                }
            }

            Divider()
                .padding(.vertical, 2)

            MenuActionButton(label: "Quit", systemImage: "power") {
                NSApplication.shared.terminate(nil)
            }

            // Loading indicator at bottom
            if tunnelManager.isLoading {
                HStack(spacing: 6) {
                    ProgressView()
                        .scaleEffect(0.6)
                    Text("Updating…")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 4)
            }
        }
        .frame(width: 300)
        .padding(.bottom, 4)
        .background(MenuBarClickAwayDismissal().frame(width: 0, height: 0))
        .alert("WireTunnels Error", isPresented: managerErrorBinding) {
            Button("OK") {
                tunnelManager.errorMessage = nil
            }
        } message: {
            Text(tunnelManager.errorMessage ?? "")
        }
    }

    private func reconnectAction(for tunnel: Tunnel) -> (() -> Void)? {
        guard tunnelManager.canReconnect(tunnel) else { return nil }
        return { Task { await tunnelManager.reconnectTunnel(tunnel) } }
    }

    private func chainRow(_ chain: HopChain) -> some View {
        let name: (UUID) -> String = { id in tunnelManager.tunnels.first { $0.id == id }?.name ?? "Missing tunnel" }
        let title = "\(name(chain.hopTunnelID)) → \(name(chain.exitTunnelID))"
        let active = tunnelManager.isChainActive(chain)
        return HStack(spacing: 8) {
            Circle()
                .fill(active ? Color.green : Color.secondary)
                .frame(width: 8, height: 8)
            Text(title)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer()
            Toggle(isOn: Binding(
                get: { active },
                set: { on in
                    guard on != active else { return }
                    Task {
                        if on {
                            await tunnelManager.connectHopChain(chain)
                        } else {
                            await tunnelManager.disconnectHopChain(chain)
                        }
                    }
                }
            )) {
                Text("Connection")
            }
            .labelsHidden()
            .toggleStyle(.switch)
            .controlSize(.small)
            .disabled(tunnelManager.isChainBusy(chain) || (!active && !tunnelManager.canConnectTunnels))
            .accessibilityLabel("Connection for chain \(title)")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 4)
    }

    private var managerErrorBinding: Binding<Bool> {
        Binding(
            get: { tunnelManager.errorMessage != nil },
            set: { isPresented in
                guard !isPresented else { return }
                tunnelManager.errorMessage = nil
            }
        )
    }

    private func openSetupSettings() {
        NSApp.activate(ignoringOtherApps: true)
        openSettings()
    }

    private func openDashboard(tunnelID: UUID? = nil) {
        MenuBarDismissalController.performNavigation {
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "dashboard")
            if let tunnelID {
                dashboardNavigation.requestTunnel(tunnelID)
            }
            DispatchQueue.main.async {
                NSApp.windows
                    .filter { $0.title == "WireTunnels" }
                    .forEach {
                        $0.deminiaturize(nil)
                        $0.makeKeyAndOrderFront(nil)
                    }
            }
        }
    }
}

// MARK: - Helpers

private func networksLabel(for tunnel: Tunnel, leaks: [IPFamilyLeak]) -> String {
    let ips = tunnel.allowedIPs
    guard !ips.isEmpty else { return "" }
    if let label = IPFamilyLeakDetector.routeLabel(allowedIPs: ips, leaks: leaks) { return label }
    if ips.count == 1 { return ips[0] }
    if ips.count == 2 { return ips.joined(separator: ", ") }
    return "\(ips[0]) +\(ips.count - 1) more"
}

private func tunnelInfoLine(for tunnel: Tunnel, leaks: [IPFamilyLeak]) -> String {
    var parts: [String] = []
    if let firstAddr = tunnel.address?.first { parts.append(firstAddr) }
    let nets = networksLabel(for: tunnel, leaks: leaks)
    if !nets.isEmpty { parts.append(nets) }
    if let connectedAt = tunnel.connectedAt {
        parts.append("⏱ \(formatDuration(since: connectedAt))")
    }
    return parts.joined(separator: " · ")
}

// MARK: - Supporting Views

private struct IPFamilyLeakNotice: View {
    let leak: IPFamilyLeak
    let unavailableReason: IPFamilyLeakFix.UnavailableReason?
    let fixAction: () -> Void
    let editAction: () -> Void

    private var message: String {
        if unavailableReason == nil, let fix = leak.fixDescription { return "\(leak.problem) \(fix)" }
        if unavailableReason == .dnsUsesFamily {
            return "\(leak.problem) \(IPFamilyLeakFix.dnsUnavailableMessage(for: leak.family))"
        }
        return leak.problem
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(leak.title, systemImage: "exclamationmark.triangle.fill")
                .font(.callout.weight(.semibold))
                .foregroundStyle(.yellow)
            Text(message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                if unavailableReason == nil {
                    Button("Disable \(leak.family.displayName)", action: fixAction)
                        .buttonStyle(.borderedProminent)
                }
                Button("Edit Tunnel…", action: editAction)
            }
            .controlSize(.small)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }
}

/// Collapsed it is one line, so the menu stays short; the router is pinged only when opened.
private struct ThisNetworkMenuSection: View {
    @ObservedObject var manager: NetworkHistoryManager
    let activeTunnelNames: [String]
    let profileName: String?
    @State private var isExpanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let lost = manager.lostVPN {
                HStack(spacing: 6) {
                    Image(systemName: "lock.open").foregroundStyle(.red)
                    Text("\(lost.title) at \(Format.clock(lost.time))").font(.caption)
                    Spacer()
                    Button("Dismiss") { manager.dismissLostVPN() }.buttonStyle(.borderless).font(.caption)
                }
            }
            DisclosureGroup(isExpanded: $isExpanded) {
                if let facts = manager.facts {
                    VStack(alignment: .leading, spacing: 2) {
                        line("This Mac", facts.address ?? "No address")
                        line("Router", (facts.router ?? "None") + (manager.routerCheck.map { " · \($0.text)" } ?? ""))
                        line("DNS", facts.dnsServers.isEmpty ? "None" : facts.dnsServers.joined(separator: ", "))
                        line("VPN", vpnNames(facts))
                        if let profileName { line("Profile", profileName) }
                    }
                    .padding(.top, 2)
                }
            } label: {
                Text("This Network: \(manager.facts?.networkName ?? "reading…")")
                    .font(.callout)
                    .lineLimit(1)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 4)
        .onChange(of: isExpanded) { _, opened in
            guard opened else { return }
            manager.sample()
            Task { await manager.checkRouter() }
        }
    }

    private func vpnNames(_ facts: NetworkFacts) -> String {
        let names = activeTunnelNames + facts.externalVPNs.map { "\($0.interface) (not WireTunnels)" }
        return names.isEmpty ? "None" : names.joined(separator: ", ")
    }

    private func line(_ title: String, _ value: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(title).foregroundStyle(.secondary).frame(width: 62, alignment: .leading)
            Text(value).lineLimit(2).truncationMode(.middle)
            Spacer(minLength: 0)
        }
        .font(.caption)
    }
}

private struct SectionHeader: View {
    let title: String

    var body: some View {
        Text(title)
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 12)
            .padding(.top, 4)
            .padding(.bottom, 2)
    }
}

private struct TunnelMenuRow: View {
    let tunnel: Tunnel
    let isActive: Bool
    var canConnect = true
    let isBusy: Bool
    var leaks: [IPFamilyLeak] = []
    var reconnectAction: (() -> Void)? = nil
    let detailAction: () -> Void
    let action: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 8) {
                Circle()
                    .fill(isActive ? Color.green : Color.secondary)
                    .frame(width: 8, height: 8)

                Text(tunnel.name)
                    .font(.body)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer()

                if let reconnectAction {
                    Button(action: reconnectAction) {
                        Label("Reconnect", systemImage: "arrow.clockwise")
                            .labelStyle(.iconOnly)
                    }
                    .buttonStyle(.borderless)
                    .help("Reconnect \(tunnel.name)")
                    .accessibilityLabel("Reconnect \(tunnel.name)")
                }

                Button(action: detailAction) {
                    Label("Open Details", systemImage: "info.circle")
                        .labelStyle(.iconOnly)
                }
                .buttonStyle(.borderless)
                .help("Open details for \(tunnel.name)")
                .accessibilityLabel("Open Details for \(tunnel.name)")

                Toggle(isOn: Binding(
                    get: { isActive },
                    set: { newValue in
                        if newValue != isActive {
                            action()
                        }
                    }
                )) {
                    Text("Connection")
                }
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(isBusy || (!isActive && !canConnect))
                .accessibilityLabel("Connection for \(tunnel.name)")
            }

            if isActive {
                let info = tunnelInfoLine(for: tunnel, leaks: leaks)
                if !info.isEmpty {
                    Text(info)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .padding(.leading, 16)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 4)
        .contentShape(Rectangle())
    }
}

private struct TunnelMenuRowWithChart: View {
    let tunnel: Tunnel
    let samples: [TrafficSample]
    let isBusy: Bool
    var leaks: [IPFamilyLeak] = []
    var reconnectAction: (() -> Void)? = nil
    let detailAction: () -> Void
    let action: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            // Name row
            HStack(spacing: 8) {
                Circle()
                    .fill(Color.green)
                    .frame(width: 8, height: 8)
                Text(tunnel.name)
                    .font(.body)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                if let reconnectAction {
                    Button(action: reconnectAction) {
                        Label("Reconnect", systemImage: "arrow.clockwise")
                            .labelStyle(.iconOnly)
                    }
                    .buttonStyle(.borderless)
                    .help("Reconnect \(tunnel.name)")
                    .accessibilityLabel("Reconnect \(tunnel.name)")
                }

                Button(action: detailAction) {
                    Label("Open Details", systemImage: "info.circle")
                        .labelStyle(.iconOnly)
                }
                .buttonStyle(.borderless)
                .help("Open details for \(tunnel.name)")
                .accessibilityLabel("Open Details for \(tunnel.name)")
                Toggle(isOn: Binding(
                    get: { true },
                    set: { isConnected in
                        if !isConnected {
                            action()
                        }
                    }
                )) {
                    Text("Connection")
                }
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(isBusy)
                .accessibilityLabel("Connection for \(tunnel.name)")
            }

            // Info: own IP · networks · duration
            let info = tunnelInfoLine(for: tunnel, leaks: leaks)
            if !info.isEmpty {
                Text(info)
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .padding(.leading, 16)
            }

            if !samples.isEmpty {
                // RX row
                HStack(spacing: 6) {
                    sparkline(samples.map(\.rxRate), color: .green)
                        .frame(width: 80, height: 18)
                    VStack(alignment: .leading, spacing: 0) {
                        Text("↓ \(formatBytes(Int64(samples.last?.rxRate ?? 0)))/s")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.green)
                        Text(formatBytes(tunnel.rxBytes) + " total")
                            .font(.system(size: 9))
                            .foregroundStyle(.secondary)
                    }
                }

                // TX row
                HStack(spacing: 6) {
                    sparkline(samples.map(\.txRate), color: .blue)
                        .frame(width: 80, height: 18)
                    VStack(alignment: .leading, spacing: 0) {
                        Text("↑ \(formatBytes(Int64(samples.last?.txRate ?? 0)))/s")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.blue)
                        Text(formatBytes(tunnel.txBytes) + " total")
                            .font(.system(size: 9))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
    }

    @ViewBuilder
    private func sparkline(_ values: [Double], color: Color) -> some View {
        let indexed = Array(values.enumerated())
        Chart(indexed, id: \.offset) { i, v in
            AreaMark(x: .value("i", i), y: .value("v", v))
                .foregroundStyle(color.opacity(0.2))
            LineMark(x: .value("i", i), y: .value("v", v))
                .foregroundStyle(color)
                .lineStyle(StrokeStyle(lineWidth: 1))
        }
        .chartXAxis(.hidden)
        .chartYAxis(.hidden)
        .chartLegend(.hidden)
    }
}

private struct MenuActionButton: View {
    let label: String
    let systemImage: String
    var role: ButtonRole? = nil
    let action: () -> Void

    var body: some View {
        Button(role: role, action: action) {
            MenuActionLabel(label: label, systemImage: systemImage)
        }
        .buttonStyle(.borderless)
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct MenuActionLabel: View {
    let label: String
    let systemImage: String

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .frame(width: 16)
            Text(label)
            Spacer()
        }
        .contentShape(Rectangle())
    }
}
