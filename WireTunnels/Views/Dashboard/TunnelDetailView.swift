import SwiftUI
import Charts
import UniformTypeIdentifiers

// MARK: - Helpers

func formatBytes(_ bytes: Int64) -> String {
    let absBytes = abs(bytes)
    switch absBytes {
    case 0 ..< 1_024:
        return "\(bytes) B"
    case 1_024 ..< 1_048_576:
        let kb = Double(bytes) / 1_024
        return String(format: "%.1f KB", kb)
    case 1_048_576 ..< 1_073_741_824:
        let mb = Double(bytes) / 1_048_576
        return String(format: "%.2f MB", mb)
    default:
        let gb = Double(bytes) / 1_073_741_824
        return String(format: "%.2f GB", gb)
    }
}

func formatDuration(since start: Date) -> String {
    let s = Int(Date.now.timeIntervalSince(start))
    if s < 60 { return "\(s)s" }
    if s < 3600 { return "\(s / 60)m \(s % 60)s" }
    let h = s / 3600; let m = (s % 3600) / 60
    return "\(h)h \(m)m"
}

func formatHandshake(_ date: Date?) -> String {
    guard let date else { return "Never" }
    let elapsed = Date.now.timeIntervalSince(date)
    switch elapsed {
    case 0 ..< 60:
        let secs = Int(elapsed)
        return "\(secs) second\(secs == 1 ? "" : "s") ago"
    case 60 ..< 3_600:
        let mins = Int(elapsed / 60)
        return "\(mins) minute\(mins == 1 ? "" : "s") ago"
    case 3_600 ..< 86_400:
        let hrs = Int(elapsed / 3_600)
        return "\(hrs) hour\(hrs == 1 ? "" : "s") ago"
    default:
        return tunnelRelativeDateFormatter.localizedString(for: date, relativeTo: .now)
    }
}

private let tunnelRelativeDateFormatter: RelativeDateTimeFormatter = {
    let formatter = RelativeDateTimeFormatter()
    formatter.unitsStyle = .full
    return formatter
}()

/// The tabs of the tunnel detail pane. The full-details page opens the right one from its summary rows.
enum TunnelDetailTab: String, CaseIterable, Identifiable {
    case overview = "Overview", sharing = "Sharing", network = "Network"
    case onDemand = "On-Demand", safety = "Safety", config = "Config"
    var id: String { rawValue }
}

// MARK: - Detail View

struct TunnelDetailView: View {
    @EnvironmentObject var tunnelManager: TunnelManager
    @EnvironmentObject var dashboardNavigation: DashboardNavigation
    let tunnel: Tunnel
    @State private var showingEditor = false
    @State private var showingDeleteConfirm = false
    @State private var showingManagedReplacement = false
    @State private var showingQRCode = false
    @State private var isTestingConnection = false
    @State private var connectionTestResult: String? = nil
    @State private var speedTestURLText: String = ""
    @State private var isSharingTunnel = false
    @State private var isProcessing = false
    @State private var isSavingAccessPolicy = false
    @State private var isLoadingConnectedUsers = false
    @State private var connectedUsers: [ManagedTunnelUserSession] = []
    @State private var errorMessage: String? = nil
    @State private var tab: TunnelDetailTab
    /// Opens the full-width details page; nil hides the button.
    var onFullDetails: (() -> Void)?

    init(tunnel: Tunnel, initialTab: TunnelDetailTab = .overview, onFullDetails: (() -> Void)? = nil) {
        self.tunnel = tunnel
        self.onFullDetails = onFullDetails
        _tab = State(initialValue: initialTab)
    }

    // On-Demand state — mirrors live.autoConnectRule, saved immediately on change.
    // Connect and disconnect are independent halves so a tunnel can e.g. connect
    // on the office Wi-Fi and disconnect on a public hotspot at the same time.
    @State private var connectEnabled: Bool                   = false
    @State private var connectInterface: AutoConnectInterface = .wifi
    @State private var connectAnyWiFi: Bool                   = true
    @State private var connectSSIDs: [String]                 = []
    @State private var connectNewSSID: String                 = ""
    @State private var connectAnyEthernet: Bool               = true
    @State private var connectEthernetSubnets: [String]       = []
    @State private var connectNewEthernetSubnet: String       = ""

    @State private var disconnectEnabled: Bool                   = false
    @State private var disconnectInterface: AutoConnectInterface = .wifi
    @State private var disconnectAnyWiFi: Bool                   = true
    @State private var disconnectSSIDs: [String]                 = []
    @State private var disconnectNewSSID: String                 = ""
    @State private var disconnectAnyEthernet: Bool               = true
    @State private var disconnectEthernetSubnets: [String]       = []
    @State private var disconnectNewEthernetSubnet: String       = ""

    @State private var knownNetworks: [String] = []

    // Kill switch — mirrors live.isKillSwitchEnabled, saved immediately on change.
    @State private var killSwitchEnabled: Bool = false

    // Split tunnel exclusions — mirrors live.excludedRoutes, saved immediately on change.
    @State private var excludedRoutes: [String] = []
    @State private var newExcludedRoute: String = ""
    // Split DNS domains — mirrors live.splitDNSDomains, saved immediately on change.
    @State private var splitDNSDomains: [String] = []
    @State private var newSplitDNSDomain: String = ""
    @State private var pendingSplitDNSDomains: [String]?
    @State private var showSplitDNSReconnectPrompt = false

    // Always read live data from TunnelManager so stats update in real-time
    /// The engine this tunnel runs on. For your own tunnels it is a menu: Automatic lets the config
    /// decide, the other two force the choice (WireGuard is refused for configs with AmneziaWG keys).
    @ViewBuilder
    private var engineBadge: some View {
        let manual = live.enginePreference != nil
        let label = Label(manual ? "\(live.engine.displayName) (chosen)" : live.engine.displayName,
                          systemImage: live.engine == .amneziaWG ? "eye.slash" : "lock.shield")
            .font(.caption)
            .foregroundStyle(.secondary)
        if isManaged {
            label.help("Shared tunnels use the engine their configuration needs.")
        } else {
            Menu {
                Picker("Engine", selection: Binding<TunnelEngine?>(
                    get: { live.enginePreference },
                    set: { choice in
                        if let message = tunnelManager.setEnginePreference(choice, for: live) { errorMessage = message }
                    }
                )) {
                    Text("Automatic (from the config)").tag(TunnelEngine?.none)
                    Text("WireGuard").tag(TunnelEngine?.some(.wireGuard))
                    Text("AmneziaWG").tag(TunnelEngine?.some(.amneziaWG))
                }
                .pickerStyle(.inline)
            } label: {
                label
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.visible)
            .fixedSize()
            .disabled(live.isActive || isProcessing)
            .help(live.isActive
                  ? "Disconnect the tunnel to change its engine."
                  : "Engine: Automatic picks AmneziaWG when the config has AmneziaWG parameters and WireGuard otherwise.")
        }
    }

    private var live: Tunnel {
        tunnelManager.tunnels.first(where: { $0.id == tunnel.id }) ?? tunnel
    }

    private var isManaged: Bool {
        live.scope == .managed
    }

    /// Shared tunnels' on-demand rule is set once by an administrator and applies to everyone;
    /// only the administrator may change it, and personal tunnels are always editable.
    private var canEditOnDemand: Bool {
        !isManaged || tunnelManager.currentUserIsAdministrator
    }

    private var connectionDisabled: Bool {
        isProcessing
            || tunnelManager.isShuttingDown
            || tunnelManager.connectionStatus(for: live) == .connecting
            || (tunnelManager.connectionStatus(for: live) == .reconnecting && !tunnelManager.canStopReconnect(live))
            || (!live.isActive && !tunnelManager.canConnectTunnels)
            || (isManaged && live.isActive && live.managedPolicy?.usersCanDisconnect == false)
            || (isManaged && !live.isActive && live.managedPolicy?.usersCanConnect == false)
    }

    private var confType: UTType {
        UTType(filenameExtension: "conf") ?? .plainText
    }

    private var connectionBinding: Binding<Bool> {
        Binding(
            get: { live.isActive },
            set: { shouldConnect in
                guard shouldConnect != live.isActive, !isProcessing else { return }
                isProcessing = true
                Task {
                    if shouldConnect {
                        await tunnelManager.connectTunnel(live)
                    } else {
                        await tunnelManager.disconnectTunnel(live)
                    }
                    isProcessing = false
                }
            }
        )
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                headerSection
                tabBar

                if tab == .overview {
                    TunnelOverviewTab(tunnel: live)
                }
                if tab == .sharing {
                    TunnelSharingTab(tunnel: live,
                                     canShare: !live.isActive && !isSharingTunnel && !isManaged,
                                     onMakeShared: makeShared)
                }

                // Interface details
                if tab == .network {
                DetailSection(title: "Interface") {
                    if let iface = live.interfaceName {
                        DetailRow(label: "Interface", value: iface)
                    }
                    if let addrs = live.address, !addrs.isEmpty {
                        DetailRow(label: "Address", value: addrs.joined(separator: ", "), monospace: true)
                    }
                    if let endpoint = live.endpoint {
                        DetailRow(label: "Endpoint", value: endpoint)
                    }
                    if !live.allowedIPs.isEmpty {
                        DetailRow(label: "Allowed IPs", value: live.allowedIPs.prefix(20).joined(separator: "\n") + (live.allowedIPs.count > 20 ? "\n… \(live.allowedIPs.count) total prefixes" : ""))
                    }
                    if !WireGuardDNS.servers(live.dns).isEmpty {
                        DetailRow(label: "DNS", value: WireGuardDNS.servers(live.dns).joined(separator: ", "))
                    }
                    if !WireGuardDNS.searchDomains(live.dns).isEmpty {
                        DetailRow(label: "Search Domains", value: WireGuardDNS.searchDomains(live.dns).joined(separator: ", "))
                    }
                    if let pubKey = live.publicKey, !pubKey.isEmpty {
                        DetailRow(label: "Public Key", value: pubKey, monospace: true)
                    }
                }
                if !isManaged {
                    InventorySettingsView(tunnel: live)
                }
                }

                // Runtime stats: the figures live in the Overview tab; the active checks stay here.
                if tab == .overview {
                DetailSection(title: "Checks") {
                    HStack(spacing: 10) {
                        Button {
                            testConnection()
                        } label: {
                            if isTestingConnection {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Label("Test Connection", systemImage: "waveform.path.ecg")
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(!live.isActive || isTestingConnection)
                        .help("Pings this tunnel's own VPN server to check latency.")

                        if let connectionTestResult {
                            Text(connectionTestResult)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if !isManaged {
                        VStack(alignment: .leading, spacing: 4) {
                            TextField("Speed test URL (optional)", text: $speedTestURLText)
                                .textFieldStyle(.roundedBorder)
                                .disableAutocorrection(true)
                                .onSubmit(saveSpeedTestURL)
                                .onChange(of: speedTestURLText) { _, newValue in
                                    if newValue.isEmpty { saveSpeedTestURL() }
                                }
                            Text("Set your own HTTPS URL to measure throughput alongside latency when testing this tunnel. Left empty, no throughput probe runs.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                }

                if tab == .sharing && isManaged && tunnelManager.currentUserIsAdministrator {
                    connectedUsersSection
                    accessControlSection
                }

                // Traffic charts — only when active and samples exist
                let samples = tunnelManager.trafficHistory[live.id] ?? []
                if tab == .overview && live.isActive && !samples.isEmpty {
                    TrafficChartsView(tunnel: live, samples: samples)
                }

                if tab == .onDemand {
                    onDemandSection
                }

                if tab == .safety {
                    killSwitchSection
                }

                if tab == .network && !isManaged {
                    // Split Tunnel Exclusions
                    splitTunnelSection
                    appSplitSection
                }

                if tab == .network {
                    // Split DNS (personal tunnels, or shared ones with admin-only editing)
                    splitDNSSection
                }

                if tab == .config {
                // Config path
                DetailSection(title: "Configuration") {
                    if isManaged {
                        DetailRow(label: "Scope", value: "Visible to all users")
                        DetailRow(label: "Editing", value: "Administrator only")
                    } else {
                        DetailRow(label: "Config Path", value: live.configPath, monospace: true)
                    }
                    if let rtPath = live.runtimeConfigPath, !isManaged {
                        DetailRow(label: "Runtime Path", value: rtPath, monospace: true)
                    }
                    DetailRow(label: "Autostart", value: live.autostart ? "Enabled" : "Disabled")
                    DetailRow(label: "Created", value: live.createdAt.formatted(date: .abbreviated, time: .shortened))
                    DetailRow(label: "Updated", value: live.updatedAt.formatted(date: .abbreviated, time: .shortened))
                }

                // Actions
                actionsSection
                }
            }
            .padding(20)
        }
        .navigationTitle(live.name)
        .onAppear {
            loadRule()
            killSwitchEnabled = live.isKillSwitchEnabled
            speedTestURLText = live.speedTestURL ?? ""
            excludedRoutes = live.excludedRoutes
            splitDNSDomains = live.effectiveSplitDNSDomains
        }
        .onChange(of: live.autoConnectRule) { _, _ in loadRule() }
        .onChange(of: live.isKillSwitchEnabled) { _, newValue in killSwitchEnabled = newValue }
        .onChange(of: live.speedTestURL) { _, newValue in speedTestURLText = newValue ?? "" }
        .onChange(of: live.excludedRoutes) { _, newValue in excludedRoutes = newValue }
        .onChange(of: live.effectiveSplitDNSDomains) { _, newValue in splitDNSDomains = newValue }
        .task {
            knownNetworks = await Task.detached { NetworkMonitorService.knownWiFiNetworkNames() }.value
        }
        .alert("Error", isPresented: .init(
            get: { errorMessage != nil },
            set: { if !$0 { errorMessage = nil } }
        )) {
            Button("OK") { errorMessage = nil }
        } message: {
            Text(errorMessage ?? "")
        }
        .confirmationDialog(
            "Delete \"\(live.name)\"?",
            isPresented: $showingDeleteConfirm,
            titleVisibility: .visible
        ) {
            Button("Delete", role: .destructive) {
                if isManaged {
                    Task { await tunnelManager.deleteManagedTunnel(live) }
                } else {
                    tunnelManager.deleteTunnel(live)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(isManaged
                 ? "This action requires administrator approval."
                 : "This action cannot be undone. The tunnel configuration file will be removed.")
        }
        .sheet(isPresented: $showingEditor) {
            ConfigEditorSheetView(tunnel: live)
                .environmentObject(tunnelManager)
        }
        .sheet(isPresented: $showingQRCode) {
            QRCodeSheetView(tunnel: live)
                .environmentObject(tunnelManager)
        }
        .fileImporter(
            isPresented: $showingManagedReplacement,
            allowedContentTypes: [confType, .plainText]
        ) { result in
            switch result {
            case .success(let url):
                Task {
                    do {
                        try await tunnelManager.replaceManagedConfig(live, with: url)
                    } catch {
                        errorMessage = error.localizedDescription
                    }
                }
            case .failure(let error):
                errorMessage = error.localizedDescription
            }
        }
    }

    // MARK: Sections

    private var headerSection: some View {
        let chain = tunnelManager.hopChains.first { $0.hopTunnelID == live.id || $0.exitTunnelID == live.id }
        let connection = tunnelManager.connectionStatus(for: live)
        let info = VStack(alignment: .leading, spacing: 4) {
            Text(live.name).font(.title2.bold()).lineLimit(2)
            Text("\(live.engine.displayName)\(live.endpoint.map { " · \($0)" } ?? "")")
                .font(.callout).foregroundStyle(.secondary).textSelection(.enabled).lineLimit(2)
        }
        let pills = FlowLayout {
            switch connection {
            case .connecting: StatusPill(text: "Connecting…", tone: .info)
            case .reconnecting: StatusPill(text: "Reconnecting…", tone: .warn)
            case .connectionLost: StatusPill(text: "Connection lost", tone: .bad)
            case .statusUnavailable: StatusPill(text: "Status unavailable", tone: .warn)
            default:
                StatusPill(text: live.isActive ? "Connected" : "Not connected", tone: live.isActive ? .good : .neutral)
            }
            if live.isActive, let connectedAt = live.connectedAt {
                Text(Format.duration(since: connectedAt)).font(.caption).foregroundStyle(.secondary)
            }
            if isManaged {
                StatusPill(text: "Shared for all users", tone: .info, showsIcon: false)
            }
            if let chain {
                StatusPill(text: chain.hopTunnelID == live.id ? "Chain · entry" : "Chain · exit", tone: .info, showsIcon: false)
            }
            engineBadge
        }
        // Name and actions share a row when there is room, otherwise the actions drop below.
        return VStack(alignment: .leading, spacing: 10) {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 12) {
                    info
                    Spacer(minLength: 12)
                    headerActions
                }
                VStack(alignment: .leading, spacing: 10) {
                    info
                    headerActions
                }
            }
            pills
        }
    }

    private var headerActions: some View {
        HStack(spacing: 8) {
                if isProcessing { ProgressView().controlSize(.small) }
                if let onFullDetails {
                    Button("Full details →", action: onFullDetails)
                        .buttonStyle(.link)
                        .help("Open this tunnel as a full-width page")
                }
                if live.isActive {
                    Button("Reconnect") { Task { await tunnelManager.reconnectTunnel(live) } }
                        .disabled(!tunnelManager.canReconnect(live))
                        .help(tunnelManager.hopChains.contains { $0.hopTunnelID == live.id || $0.exitTunnelID == live.id }
                              ? "Stop and start the tunnel, or both tunnels while its chain is up" : "Stop and start this tunnel")
                }
                Button {
                    connectionBinding.wrappedValue = !live.isActive
                } label: {
                    Text(live.isActive ? "Disconnect" : "Connect").frame(minWidth: 70)
                }
                .buttonStyle(.borderedProminent)
                .tint(live.isActive ? Color.red : Color.accentColor)
                .disabled(connectionDisabled)
                .accessibilityLabel("\(live.isActive ? "Disconnect" : "Connect") \(live.name)")
                if !isManaged {
                    Button {
                        tunnelManager.toggleFavorite(live)
                    } label: {
                        Image(systemName: live.isFavorite ? "star.fill" : "star")
                            .foregroundStyle(live.isFavorite ? Color.yellow : Color.secondary)
                    }
                    .buttonStyle(.bordered)
                    .help(live.isFavorite ? "Remove from favorites" : "Add to favorites")
                }
        }
    }

    private var tabBar: some View {
        TabStrip(tabs: TunnelDetailTab.allCases, selection: $tab)
    }

    // MARK: On-Demand Section

    private var connectedUsersSection: some View {
        DetailSection(title: "Connected Users") {
            if isLoadingConnectedUsers {
                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Loading...")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            } else if connectedUsers.isEmpty {
                Text("Visible to administrators.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(connectedUsers) { session in
                        HStack(spacing: 8) {
                            Image(systemName: "person.crop.circle.fill")
                                .foregroundStyle(.secondary)
                            Text(session.username)
                                .font(.subheadline.weight(.medium))
                            Spacer()
                            Text(session.connectedAt.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Button {
                loadConnectedUsers()
            } label: {
                Label("Show Connected Users", systemImage: "person.2")
            }
            .buttonStyle(.bordered)
            .disabled(isLoadingConnectedUsers)
        }
    }

    private var accessControlSection: some View {
        let policy = live.managedPolicy ?? ManagedTunnelPolicy()
        return DetailSection(title: "User Access") {
            Text("Controls what other users of this Mac can do with this shared tunnel from their own account. Administrators are never restricted.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Toggle(isOn: Binding(
                get: { policy.usersCanConnect },
                set: { saveAccessPolicy(usersCanConnect: $0, usersCanDisconnect: policy.usersCanDisconnect) }
            )) {
                Label("Allow users to connect", systemImage: "power")
                    .font(.subheadline.weight(.medium))
            }
            .toggleStyle(.switch)
            .disabled(isSavingAccessPolicy)

            Toggle(isOn: Binding(
                get: { policy.usersCanDisconnect },
                set: { saveAccessPolicy(usersCanConnect: policy.usersCanConnect, usersCanDisconnect: $0) }
            )) {
                Label("Allow users to disconnect", systemImage: "poweroff")
                    .font(.subheadline.weight(.medium))
            }
            .toggleStyle(.switch)
            .disabled(isSavingAccessPolicy)
        }
    }

    private func saveAccessPolicy(usersCanConnect: Bool, usersCanDisconnect: Bool) {
        guard tunnelManager.currentUserIsAdministrator, !isSavingAccessPolicy else { return }
        isSavingAccessPolicy = true
        Task {
            do {
                try await tunnelManager.updateManagedAccessPolicy(
                    for: live,
                    usersCanConnect: usersCanConnect,
                    usersCanDisconnect: usersCanDisconnect
                )
            } catch {
                errorMessage = error.localizedDescription
            }
            isSavingAccessPolicy = false
        }
    }

    private var onDemandSection: some View {
        DetailSection(title: "On-Demand") {
            if isManaged {
                Text(tunnelManager.currentUserIsAdministrator
                     ? "As administrator, changes here apply to all users of this shared tunnel."
                     : "Set by your administrator and applied to all users. You can't change it here.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Text("Connect and disconnect rules are independent — a tunnel can connect on one network and disconnect on another.")
                .font(.caption)
                .foregroundStyle(.secondary)

            OnDemandMatchSection(
                title: "Connect",
                systemImage: "bolt.fill",
                enabled: $connectEnabled,
                interface: $connectInterface,
                anyWiFi: $connectAnyWiFi,
                ssids: $connectSSIDs,
                newSSID: $connectNewSSID,
                anyEthernet: $connectAnyEthernet,
                ethernetSubnets: $connectEthernetSubnets,
                newEthernetSubnet: $connectNewEthernetSubnet,
                knownNetworks: knownNetworks,
                currentSSID: tunnelManager.networkMonitor.currentSSID,
                currentEthernetAddresses: tunnelManager.networkMonitor.ethernetAddresses,
                canEdit: canEditOnDemand,
                hasWiFiNamePermission: tunnelManager.networkMonitor.hasWiFiNamePermission,
                onRequestWiFiPermission: { tunnelManager.networkMonitor.requestWiFiNamePermissionIfNeeded() },
                onOpenLocationSettings: { tunnelManager.networkMonitor.openLocationSettings() },
                onSave: saveRule
            )

            Divider()

            OnDemandMatchSection(
                title: "Disconnect",
                systemImage: "bolt.slash.fill",
                enabled: $disconnectEnabled,
                interface: $disconnectInterface,
                anyWiFi: $disconnectAnyWiFi,
                ssids: $disconnectSSIDs,
                newSSID: $disconnectNewSSID,
                anyEthernet: $disconnectAnyEthernet,
                ethernetSubnets: $disconnectEthernetSubnets,
                newEthernetSubnet: $disconnectNewEthernetSubnet,
                knownNetworks: knownNetworks,
                currentSSID: tunnelManager.networkMonitor.currentSSID,
                currentEthernetAddresses: tunnelManager.networkMonitor.ethernetAddresses,
                canEdit: canEditOnDemand,
                hasWiFiNamePermission: tunnelManager.networkMonitor.hasWiFiNamePermission,
                onRequestWiFiPermission: { tunnelManager.networkMonitor.requestWiFiNamePermissionIfNeeded() },
                onOpenLocationSettings: { tunnelManager.networkMonitor.openLocationSettings() },
                onSave: saveRule
            )

            if connectEnabled || disconnectEnabled {
                Divider()
                HStack(spacing: 16) {
                    onDemandStatusIndicator(
                        label: "Connect",
                        matches: connectEnabled && tunnelManager.networkMonitor.matchesConnect(live)
                    )
                    onDemandStatusIndicator(
                        label: "Disconnect",
                        matches: disconnectEnabled && tunnelManager.networkMonitor.matchesDisconnect(live)
                    )
                }
            }
        }
    }

    private func onDemandStatusIndicator(label: String, matches: Bool) -> some View {
        HStack(spacing: 6) {
            Circle()
                .fill(matches ? Color.green : Color.secondary)
                .frame(width: 7, height: 7)
            Text("\(label) rule \(matches ? "matches" : "doesn't match") current network")
                .font(.caption)
                .foregroundStyle(matches ? .green : .secondary)
        }
    }

    // MARK: On-Demand Helpers

    private func loadRule() {
        let rule = live.autoConnectRule

        connectEnabled   = rule.connect.enabled
        connectInterface = rule.connect.interface
        connectAnyWiFi   = rule.connect.matchesAnyWiFi
        connectSSIDs     = rule.connect.wifiSSIDs
        connectNewSSID   = ""
        connectAnyEthernet = rule.connect.matchesAnyEthernet
        connectEthernetSubnets = rule.connect.ethernetSubnets
        connectNewEthernetSubnet = ""

        disconnectEnabled   = rule.disconnect.enabled
        disconnectInterface = rule.disconnect.interface
        disconnectAnyWiFi   = rule.disconnect.matchesAnyWiFi
        disconnectSSIDs     = rule.disconnect.wifiSSIDs
        disconnectNewSSID   = ""
        disconnectAnyEthernet = rule.disconnect.matchesAnyEthernet
        disconnectEthernetSubnets = rule.disconnect.ethernetSubnets
        disconnectNewEthernetSubnet = ""
    }

    private func saveRule() {
        guard canEditOnDemand else { return }
        let rule = AutoConnectRule(
            connect: AutoConnectNetworkMatch(
                enabled: connectEnabled,
                interface: connectInterface,
                wifiSSIDs: connectAnyWiFi ? [] : connectSSIDs,
                ethernetSubnets: connectAnyEthernet ? [] : connectEthernetSubnets
            ),
            disconnect: AutoConnectNetworkMatch(
                enabled: disconnectEnabled,
                interface: disconnectInterface,
                wifiSSIDs: disconnectAnyWiFi ? [] : disconnectSSIDs,
                ethernetSubnets: disconnectAnyEthernet ? [] : disconnectEthernetSubnets
            )
        )
        if isManaged {
            Task {
                do {
                    try await tunnelManager.updateManagedAutoConnectRule(for: live, rule: rule)
                } catch {
                    errorMessage = error.localizedDescription
                    loadRule() // revert the UI to the last confirmed shared state
                }
            }
        } else {
            if !tunnelManager.updateAutoConnectRule(for: live, rule: rule) {
                loadRule()
            }
        }
    }

    // MARK: Kill Switch

    private var killSwitchSection: some View {
        DetailSection(title: "Kill Switch") {
            if isManaged {
                Text(tunnelManager.currentUserIsAdministrator
                     ? "As administrator, changes here apply to all users of this shared tunnel."
                     : "Set by your administrator and applied to all users. You can't change it here.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Toggle(isOn: Binding(
                get: { killSwitchEnabled },
                set: { newValue in
                    // Only a real user toggle should trigger a save — unlike a plain
                    // .onChange(of: killSwitchEnabled), this setter isn't invoked when
                    // onAppear/onChange(of: live.isKillSwitchEnabled) merely syncs the
                    // local state from what's already persisted, so re-mounting this
                    // view no longer re-saves and re-arms the kill switch for no reason.
                    killSwitchEnabled = newValue
                    saveKillSwitch()
                }
            )) {
                Label("Block traffic if this tunnel drops", systemImage: "shield.lefthalf.filled")
                    .font(.subheadline.weight(.medium))
            }
            .toggleStyle(.switch)
            .disabled(!canEditOnDemand)

            Text("Blocks all other network traffic until this tunnel reconnects. Disconnecting it yourself does not trigger a block.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if !isManaged {
                Toggle(isOn: Binding(
                    get: { live.ipFamilyLeakWarningAcknowledged },
                    set: { tunnelManager.updateIPFamilyLeakAcknowledgement(for: live, acknowledged: $0) }
                )) {
                    Label("Don't warn about IPv4 / IPv6 leaks for this tunnel", systemImage: "bell.slash")
                        .font(.subheadline.weight(.medium))
                }
                .toggleStyle(.switch)

                Text("Use this if routing only one IP family is intentional.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func saveKillSwitch() {
        guard canEditOnDemand else { return }
        if isManaged {
            Task {
                do {
                    try await tunnelManager.updateManagedKillSwitch(for: live, enabled: killSwitchEnabled)
                } catch {
                    errorMessage = error.localizedDescription
                    killSwitchEnabled = live.isKillSwitchEnabled // revert the UI to the last confirmed shared state
                }
            }
        } else {
            tunnelManager.updateKillSwitch(for: live, enabled: killSwitchEnabled)
        }
    }

    // MARK: Split Tunnel Exclusions

    private var splitTunnelSection: some View {
        DetailSection(title: "Split Tunnel Exclusions") {
            Text("Traffic to these ranges bypasses this tunnel and goes out your regular connection instead, even while connected.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if !excludedRoutes.isEmpty {
                VStack(spacing: 4) {
                    ForEach(excludedRoutes, id: \.self) { cidr in
                        HStack {
                            Image(systemName: "arrow.triangle.branch")
                                .foregroundStyle(.secondary)
                                .font(.caption)
                            Text(cidr)
                                .font(.system(.subheadline, design: .monospaced))
                            Spacer()
                            Button {
                                excludedRoutes.removeAll { $0 == cidr }
                                saveExcludedRoutes()
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(.red)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                    }
                }
            }

            HStack {
                TextField("CIDR to exclude, e.g. 10.0.5.0/24", text: $newExcludedRoute)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .disableAutocorrection(true)
                    .onSubmit(addExcludedRoute)
                Button("Add", action: addExcludedRoute)
                    .buttonStyle(.bordered)
                    .disabled(newExcludedRoute.trimmingCharacters(in: .whitespaces).isEmpty ||
                              excludedRoutes.contains(newExcludedRoute.trimmingCharacters(in: .whitespaces)))
            }
        }
    }

    // MARK: App-based split tunnel

    private var appSplitSection: some View {
        DetailSection(title: "Only These Apps") {
            Text("An added app, including the commands run inside it, reaches this tunnel's AllowedIPs through the tunnel, and everything else through your regular connection, like every other app. With 0.0.0.0/0, ::/0 in AllowedIPs, all of the app's traffic goes through the tunnel. While the tunnel is off, the app cannot reach its addresses.")
                .font(.caption)
                .foregroundStyle(.secondary)

            ForEach(live.splitApps, id: \.self) { id in
                HStack {
                    Image(systemName: "app.badge")
                        .foregroundStyle(.secondary)
                        .font(.caption)
                    VStack(alignment: .leading, spacing: 0) {
                        Text(Self.appName(id)).font(.subheadline)
                        Text(id).font(.caption2).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        tunnelManager.updateSplitApps(for: live, apps: live.splitApps.filter { $0 != id })
                    } label: {
                        Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
            }

            HStack {
                Button("Add App…", action: addSplitApp)
                    .buttonStyle(.bordered)
                    .disabled(live.isActive)
                if live.isActive {
                    Text("Disconnect to change the apps.").font(.caption).foregroundStyle(.secondary)
                }
            }
            if !live.splitApps.isEmpty {
                AppSplitExtensionStatus(service: tunnelManager.appSplit)
            }
        }
    }

    private static func appName(_ id: String) -> String {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: id)
            .map { FileManager.default.displayName(atPath: $0.path).replacingOccurrences(of: ".app", with: "") } ?? id
    }

    private func addSplitApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let id = Bundle(url: url)?.bundleIdentifier, AppSplit.isValidAppID(id) else {
            tunnelManager.errorMessage = "That app has no usable identifier."
            return
        }
        guard !live.splitApps.contains(id) else { return }
        tunnelManager.updateSplitApps(for: live, apps: live.splitApps + [id])
    }

    private func addExcludedRoute() {
        let cidr = newExcludedRoute.trimmingCharacters(in: .whitespaces)
        guard !cidr.isEmpty, !excludedRoutes.contains(cidr) else { return }
        excludedRoutes.append(cidr)
        newExcludedRoute = ""
        saveExcludedRoutes()
    }

    private func saveExcludedRoutes() {
        tunnelManager.updateExcludedRoutes(for: live, routes: excludedRoutes)
    }

    // MARK: Split DNS

    private var splitDNSSection: some View {
        DetailSection(title: "Split DNS") {
            Text("Use this tunnel's DNS servers only for these domains (e.g. lan, corp.example); every other name keeps using your normal DNS. Adding the first domain or removing the last one reconnects the tunnel.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if WireGuardDNS.servers(live.dns).isEmpty {
                Text("This tunnel has no DNS server configured, so there is nothing to route.")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            if !splitDNSDomains.isEmpty {
                VStack(spacing: 4) {
                    ForEach(splitDNSDomains, id: \.self) { domain in
                        HStack {
                            Image(systemName: "network")
                                .foregroundStyle(.secondary)
                                .font(.caption)
                            Text(domain)
                                .font(.system(.subheadline, design: .monospaced))
                            Spacer()
                            if canEditOnDemand {
                                Button {
                                    saveSplitDNSDomains(splitDNSDomains.filter { $0 != domain })
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                        .foregroundStyle(.red)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                    }
                }
            }

            if canEditOnDemand {
            HStack {
                TextField("Domain, e.g. lan or corp.example", text: $newSplitDNSDomain)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .disableAutocorrection(true)
                    .onSubmit(addSplitDNSDomain)
                Button("Add", action: addSplitDNSDomain)
                    .buttonStyle(.bordered)
                    .disabled(TunnelManager.normalizedSplitDNSDomain(newSplitDNSDomain) == nil)
            }
            }
        }
        .confirmationDialog(
            "Reconnect \(live.name) to apply this change?",
            isPresented: $showSplitDNSReconnectPrompt,
            titleVisibility: .visible
        ) {
            Button("Reconnect Now") { applySplitDNS(pendingSplitDNSDomains ?? splitDNSDomains, reconnect: true) }
            Button("Apply Later") { applySplitDNS(pendingSplitDNSDomains ?? splitDNSDomains, reconnect: false) }
            Button("Cancel", role: .cancel) { pendingSplitDNSDomains = nil }
        } message: {
            Text("This briefly interrupts the connection. Without a reconnect the system-wide DNS stays as it was until the next connect.")
        }
    }

    private func addSplitDNSDomain() {
        guard let domain = TunnelManager.normalizedSplitDNSDomain(newSplitDNSDomain) else { return }
        newSplitDNSDomain = ""
        guard !splitDNSDomains.contains(domain) else { return }
        saveSplitDNSDomains(splitDNSDomains + [domain])
    }

    private func saveSplitDNSDomains(_ domains: [String]) {
        guard canEditOnDemand else { return }
        if tunnelManager.splitDNSChangeNeedsReconnect(for: live, newDomains: domains) {
            pendingSplitDNSDomains = domains
            splitDNSDomains = domains
            showSplitDNSReconnectPrompt = true
        } else {
            applySplitDNS(domains, reconnect: false)
        }
    }

    private func applySplitDNS(_ domains: [String], reconnect: Bool) {
        pendingSplitDNSDomains = nil
        splitDNSDomains = domains
        if isManaged {
            Task {
                do {
                    try await tunnelManager.updateManagedSplitDNSDomains(for: live, domains: domains, reconnect: reconnect)
                } catch {
                    errorMessage = error.localizedDescription
                    splitDNSDomains = live.effectiveSplitDNSDomains
                }
            }
        } else {
            tunnelManager.updateSplitDNSDomains(for: live, domains: domains, reconnect: reconnect)
        }
    }

    private var actionsSection: some View {
        HStack(spacing: 12) {
            if !isManaged {
                Button {
                    tunnelManager.toggleFavorite(live)
                } label: {
                    Label(
                        live.isFavorite ? "Remove Favorite" : "Add Favorite",
                        systemImage: live.isFavorite ? "star.slash" : "star"
                    )
                }
                .buttonStyle(.bordered)

                Button {
                    showingEditor = true
                } label: {
                    Label("Edit Config", systemImage: "pencil")
                }
                .buttonStyle(.bordered)

                Button {
                    do {
                        let copy = try tunnelManager.duplicateTunnel(live)
                        dashboardNavigation.requestTunnel(copy.id)
                    } catch {
                        errorMessage = error.localizedDescription
                    }
                } label: {
                    Label("Duplicate", systemImage: "doc.on.doc")
                }
                .buttonStyle(.bordered)
                .help("Create a disconnected copy of this tunnel")

                Button {
                    makeShared()
                } label: {
                    Label("Make Shared", systemImage: "person.2.fill")
                }
                .buttonStyle(.bordered)
                .disabled(live.isActive || isSharingTunnel)
                .help(live.isActive
                      ? "Disconnect the tunnel before making it visible to all users."
                      : "Make this tunnel visible to all users. Administrator approval is required.")

                Button {
                    showingQRCode = true
                } label: {
                    Label("Show QR Code", systemImage: "qrcode")
                }
                .buttonStyle(.bordered)
            } else {
                if tunnelManager.currentUserIsAdministrator {
                    Button {
                        showingEditor = true
                    } label: {
                        Label("Edit Config", systemImage: "pencil")
                    }
                    .buttonStyle(.bordered)
                }

                Button {
                    showingManagedReplacement = true
                } label: {
                    Label("Replace Managed Config", systemImage: "arrow.triangle.2.circlepath")
                }
                .buttonStyle(.bordered)
                .disabled(live.isActive)
            }

            Spacer()

            Button(role: .destructive) {
                showingDeleteConfirm = true
            } label: {
                Label(isManaged ? "Delete Managed Tunnel" : "Delete Tunnel", systemImage: "trash")
            }
            .buttonStyle(.bordered)
            .tint(.red)
            .disabled(live.isActive)
            .help(live.isActive ? "Disconnect the tunnel before deleting." : "Delete this tunnel permanently.")
        }
    }

    private func testConnection() {
        isTestingConnection = true
        connectionTestResult = nil
        Task {
            switch await tunnelManager.testConnection(for: live) {
            case .success(let averageMs, let throughputMbps):
                if let throughputMbps {
                    connectionTestResult = String(format: "%.0f ms avg, %.1f Mbps", averageMs, throughputMbps)
                } else {
                    connectionTestResult = String(format: "%.0f ms avg", averageMs)
                }
            case .unreachable:
                connectionTestResult = "Unreachable"
            case .unknownEndpoint:
                connectionTestResult = "Endpoint unknown"
            }
            isTestingConnection = false
        }
    }

    private func saveSpeedTestURL() {
        guard !isManaged else { return }
        tunnelManager.updateSpeedTestURL(for: live, url: speedTestURLText)
    }

    private func makeShared() {
        isSharingTunnel = true
        Task {
            do {
                try await tunnelManager.makeTunnelShared(live)
            } catch {
                errorMessage = error.localizedDescription
            }
            isSharingTunnel = false
        }
    }

    private func loadConnectedUsers() {
        isLoadingConnectedUsers = true
        Task {
            do {
                connectedUsers = try await tunnelManager.connectedUsers(for: live)
            } catch {
                errorMessage = error.localizedDescription
            }
            isLoadingConnectedUsers = false
        }
    }
}

// MARK: - Supporting Views

private struct DetailSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.headline)
                .foregroundStyle(.primary)

            VStack(alignment: .leading, spacing: 8) {
                content
            }
        }
    }
}

private struct DetailRow: View {
    let label: String
    let value: String
    var monospace: Bool = false

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .frame(width: 130, alignment: .leading)

            Text(value)
                .font(monospace ? .system(.subheadline, design: .monospaced) : .subheadline)
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

// MARK: - Traffic Charts

private struct TrafficChartsView: View {
    let tunnel: Tunnel
    let samples: [TrafficSample]

    private var lastRxRate: Double { samples.last?.rxRate ?? 0 }
    private var lastTxRate: Double { samples.last?.txRate ?? 0 }

    var body: some View {
        DetailSection(title: "Traffic (last 60s)") {
            // RX
            HStack {
                Label(formatBytes(Int64(lastRxRate)) + "/s", systemImage: "arrow.down.circle.fill")
                    .foregroundStyle(.green)
                    .font(.subheadline.monospacedDigit())
                Spacer()
                Text("Total received: \(formatBytes(tunnel.rxBytes))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Chart(samples) { s in
                AreaMark(x: .value("Time", s.timestamp), y: .value("RX", s.rxRate))
                    .foregroundStyle(.green.opacity(0.15))
                LineMark(x: .value("Time", s.timestamp), y: .value("RX", s.rxRate))
                    .foregroundStyle(.green)
                    .lineStyle(StrokeStyle(lineWidth: 1.5))
            }
            .chartXAxis(.hidden)
            .chartYAxis {
                AxisMarks(position: .trailing, values: .automatic(desiredCount: 3)) { value in
                    AxisValueLabel {
                        if let v = value.as(Double.self) {
                            Text(formatBytes(Int64(v)) + "/s")
                                .font(.system(.caption2, design: .monospaced))
                        }
                    }
                }
            }
            .frame(height: 64)

            // TX
            HStack {
                Label(formatBytes(Int64(lastTxRate)) + "/s", systemImage: "arrow.up.circle.fill")
                    .foregroundStyle(.blue)
                    .font(.subheadline.monospacedDigit())
                Spacer()
                Text("Total sent: \(formatBytes(tunnel.txBytes))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Chart(samples) { s in
                AreaMark(x: .value("Time", s.timestamp), y: .value("TX", s.txRate))
                    .foregroundStyle(.blue.opacity(0.15))
                LineMark(x: .value("Time", s.timestamp), y: .value("TX", s.txRate))
                    .foregroundStyle(.blue)
                    .lineStyle(StrokeStyle(lineWidth: 1.5))
            }
            .chartXAxis(.hidden)
            .chartYAxis {
                AxisMarks(position: .trailing, values: .automatic(desiredCount: 3)) { value in
                    AxisValueLabel {
                        if let v = value.as(Double.self) {
                            Text(formatBytes(Int64(v)) + "/s")
                                .font(.system(.caption2, design: .monospaced))
                        }
                    }
                }
            }
            .frame(height: 64)
        }
    }
}

// MARK: - Config Editor Sheet Wrapper

private struct ConfigEditorSheetView: View {
    @EnvironmentObject var tunnelManager: TunnelManager
    @Environment(\.dismiss) var dismiss
    let tunnel: Tunnel

    @State private var selectedTab = 1  // default: Advanced Editor
    @State private var tunnelName: String = ""
    // Basic form fields
    @State private var privateKey: String = ""
    @State private var address: String = ""
    @State private var dns: String = ""
    @State private var searchDomains: String = ""
    @State private var peerPublicKey: String = ""
    @State private var presharedKey: String = ""
    @State private var endpoint: String = ""
    @State private var allowedIPs: String = ""
    @State private var persistentKeepalive: String = ""
    // AmneziaWG-only keys have no fields in the basic form; they are carried through unchanged
    // so saving from it cannot silently turn the tunnel into plain WireGuard.
    @State private var amneziaInterface: [(name: String, value: String)] = []
    @State private var amneziaPeer: [(name: String, value: String)] = []
    // Advanced editor
    @State private var advancedContent: String = ""

    @StateObject private var loadingState = TunnelConfigLoadingState()
    @State private var isSaving = false
    @State private var error: String? = nil

    private var dnsComposition: (line: String, invalidDomains: [String]) {
        WireGuardDNS.compose(servers: dns, searchDomains: searchDomains)
    }

    private var usesAmneziaWG: Bool { !amneziaInterface.isEmpty || !amneziaPeer.isEmpty }

    private func keyLines(_ entries: [(name: String, value: String)]) -> String {
        entries.map { "\($0.name) = \($0.value)" }.joined(separator: "\n")
    }

    private var generatedConfig: String {
        """
        [Interface]
        PrivateKey = \(privateKey)
        Address = \(address)
        \(dnsComposition.line.isEmpty ? "" : "DNS = \(dnsComposition.line)\n")\(keyLines(amneziaInterface))
        [Peer]
        PublicKey = \(peerPublicKey)
        \(presharedKey.isEmpty ? "" : "PresharedKey = \(presharedKey)\n")Endpoint = \(endpoint)
        AllowedIPs = \(allowedIPs)
        \(persistentKeepalive.isEmpty ? "" : "PersistentKeepalive = \(persistentKeepalive)\n")\(keyLines(amneziaPeer))
        """
    }

    private var effectiveConfig: String {
        selectedTab == 0 ? generatedConfig : advancedContent
    }

    private var canSave: Bool {
        guard loadingState.canEdit else { return false }
        let name = tunnelName.trimmingCharacters(in: .whitespacesAndNewlines)
        if selectedTab == 0 {
            return !name.isEmpty && !privateKey.isEmpty && !address.isEmpty && dnsComposition.invalidDomains.isEmpty
        } else {
            return !name.isEmpty && !advancedContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Edit Config — \(tunnel.name)")
                    .font(.headline)
                Spacer()
            }
            .padding()

            Divider()

            Picker("", selection: $selectedTab) {
                Text("Basic Form").tag(0)
                Text("Advanced Editor").tag(1)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            .padding(.vertical, 10)

            Divider()

            if loadingState.isLoading {
                ProgressView("Loading configuration...")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let loadError = loadingState.error {
                VStack(spacing: 12) {
                    Text("Unable to load configuration").font(.headline)
                    Text(loadError).foregroundStyle(.secondary)
                    Button("Retry") { Task { await loadFields() } }
                }
                .padding()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if selectedTab == 0 {
                basicFormView
            } else {
                advancedEditorView
            }

            Divider()

            HStack {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                if isSaving { ProgressView().controlSize(.small) }
                Button("Save") { save() }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canSave || isSaving)
                    .keyboardShortcut(.defaultAction)
            }
            .padding()
        }
        .sheetFrame(width: 560, height: 600)
        .task { await loadFields() }
        .alert("Save Error", isPresented: .init(
            get: { error != nil },
            set: { if !$0 { error = nil } }
        )) {
            Button("OK") { error = nil }
        } message: {
            Text(error ?? "")
        }
    }

    private var basicFormView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                FormSection(title: "General") {
                    FormRow(label: "Tunnel Name") {
                        TextField("my_vpn", text: $tunnelName)
                            .textFieldStyle(.roundedBorder)
                    }
                }
                FormSection(title: "Interface") {
                    FormRow(label: "Engine") {
                        Text(usesAmneziaWG
                             ? "AmneziaWG: its parameters are kept as they are. Edit them in the Advanced Editor."
                             : "Chosen with the engine menu at the top of the tunnel (Automatic by default). Adding AmneziaWG parameters (Jc, S1, H1 …) in the Advanced Editor switches this tunnel to AmneziaWG.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    FormRow(label: "Private Key") {
                        SecureField("Base64 encoded key", text: $privateKey)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    FormRow(label: "Address") {
                        TextField("10.0.0.2/24", text: $address)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    FormRow(label: "DNS") {
                        TextField("1.1.1.1", text: $dns)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    FormRow(label: "Search Domains") {
                        VStack(alignment: .leading, spacing: 4) {
                            TextField("office.lan, corp.lan", text: $searchDomains)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                            if !dnsComposition.invalidDomains.isEmpty {
                                Text("Not a valid domain: \(dnsComposition.invalidDomains.joined(separator: ", "))")
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                }
                FormSection(title: "Peer") {
                    FormRow(label: "Public Key") {
                        TextField("Server public key", text: $peerPublicKey)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    FormRow(label: "Preshared Key") {
                        TextField("Optional", text: $presharedKey)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    FormRow(label: "Endpoint") {
                        TextField("vpn.example.com:51820", text: $endpoint)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    FormRow(label: "Allowed IPs") {
                        TextField("0.0.0.0/0", text: $allowedIPs)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    FormRow(label: "Keepalive") {
                        TextField("25", text: $persistentKeepalive)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 100)
                    }
                }
            }
            .padding()
        }
    }

    private var advancedEditorView: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                Text("Tunnel Name")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(width: 110, alignment: .trailing)
                TextField("my_vpn", text: $tunnelName)
                    .textFieldStyle(.roundedBorder)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            ConfigEditorView(content: $advancedContent)
                .padding(8)
        }
    }

    private func loadFields() async {
        tunnelName = tunnel.name
        await loadingState.load(
            configURL: URL(fileURLWithPath: tunnel.configPath),
            managedTunnelID: tunnel.scope == .managed ? tunnel.id : nil,
            readManagedConfig: { try await tunnelManager.readManagedConfig(id: $0) }
        )
        guard let contents = loadingState.contents else { return }
        advancedContent = contents
        let parsed = WireGuardConfigParser().parse(string: advancedContent)
        privateKey = parsed.privateKey ?? ""
        address = parsed.address.joined(separator: ", ")
        dns = WireGuardDNS.servers(parsed.dns).joined(separator: ", ")
        searchDomains = WireGuardDNS.searchDomains(parsed.dns).joined(separator: ", ")
        peerPublicKey = parsed.peerPublicKey ?? ""
        presharedKey = parsed.presharedKey ?? ""
        endpoint = parsed.endpoint ?? ""
        allowedIPs = parsed.allowedIPs.joined(separator: ", ")
        persistentKeepalive = parsed.persistentKeepalive.map { String($0) } ?? ""
        amneziaInterface = parsed.amneziaInterface
        amneziaPeer = parsed.amneziaPeer
    }

    private func save() {
        guard canSave, !isSaving else { return }
        let displayName = ConfigStorageService.displayName(for: tunnelName)
        isSaving = true
        Task {
            do {
                try await tunnelManager.updateTunnel(tunnel, name: displayName, configContent: effectiveConfig)
                dismiss()
            } catch {
                self.error = error.localizedDescription
            }
            isSaving = false
        }
    }
}

// MARK: - QR Code Sheet

private struct QRCodeSheetView: View {
    @Environment(\.dismiss) var dismiss
    let tunnel: Tunnel

    @State private var qrImage: NSImage? = nil
    @State private var loadError: String? = nil

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("QR Code — \(tunnel.name)")
                    .font(.headline)
                Spacer()
            }
            .padding()

            Divider()

            VStack(spacing: 16) {
                Label("Contains this tunnel's private key — only share it with a device you trust.", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 320)

                if let qrImage {
                    Image(nsImage: qrImage)
                        .interpolation(.none)
                        .resizable()
                        .frame(width: 260, height: 260)
                } else {
                    Text(loadError ?? "Unable to generate QR code for this tunnel.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .frame(width: 260, height: 260)
                }

                Text("Scan with the WireGuard app on another device to import this tunnel.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(24)

            Divider()

            HStack {
                Spacer()
                Button("Close") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding()
        }
        .frame(width: 380, height: 460)
        .onAppear { loadQRCode() }
    }

    private func loadQRCode() {
        guard let contents = try? String(contentsOfFile: tunnel.configPath, encoding: .utf8) else {
            loadError = "Unable to read this tunnel's configuration."
            return
        }
        guard let image = QRCodeService.generate(from: contents) else {
            loadError = "This configuration is too large to encode as a QR code."
            return
        }
        qrImage = image
    }
}


/// Whether the proxy extension is installed, with the button that asks macOS to install it.
private struct AppSplitExtensionStatus: View {
    @ObservedObject var service: AppSplitProxyService

    var body: some View {
        HStack(spacing: 8) {
            switch service.state {
            case .ready:
                Label("App split is active", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            case .needsApproval:
                Label("Allow WireTunnels in System Settings > Privacy & Security", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            case .failed(let message):
                Label(message, systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                Button("Retry") { Task { await service.installExtension() } }
            case .unknown:
                Button("Install App Split Extension") { Task { await service.installExtension() } }
                    .buttonStyle(.borderedProminent)
            }
        }
        .font(.caption)
    }
}
