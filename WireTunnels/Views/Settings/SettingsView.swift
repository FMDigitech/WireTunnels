import SwiftUI
import OSLog
import ServiceManagement

// MARK: - Settings View

struct SettingsView: View {
    @EnvironmentObject var tunnelManager: TunnelManager
    @EnvironmentObject var updaterService: UpdaterService
    @Environment(\.openURL) private var openURL

    @AppStorage("launchAtLogin")     var launchAtLogin    = false
    @AppStorage("showNotifications") var showNotifications = false
    @AppStorage("showRawOutput")     var showRawOutput    = false
    @AppStorage("hideDockIcon")      var hideDockIcon     = false
    @AppStorage("launchInBackground") var launchInBackground = false
    @AppStorage("monochromeMenuBarIcon") var monochromeMenuBarIcon = false
    @AppStorage("notchEnabled")      var notchEnabled     = false
    @AppStorage("notchShowStats")    var notchShowStats   = true
    @AppStorage("notchHoverOnly")    var notchHoverOnly   = false

    @State private var category: SettingsCategory = .behavior
    @AppStorage(TunnelManager.autoRecoveryKey) private var reconnectUnresponsive = false
    @State private var showingResetConfirm = false
    @State private var isRedetecting = false
    @ObservedObject private var logService: LogService = .shared
    private let notificationService = NotificationService.shared

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                Picker("Category", selection: $category) {
                    ForEach(SettingsCategory.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                // MARK: Monitoring
                SettingsSection(title: "Monitoring", systemImage: "waveform.path.ecg") {
                    MonitoringSettingsView()
                    Divider()
                    Toggle(isOn: $reconnectUnresponsive) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Reconnect tunnels that stop answering").font(.callout.weight(.semibold))
                            Text("Judged only on WireGuard's own handshake and traffic counters; no host is contacted for this. Up to 3 attempts, further apart each time. If a restart fails, the tunnel stays disconnected and you are told.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                }

                // MARK: WireGuard Tools
                SettingsSection(title: "WireGuard Tools", systemImage: "wrench.and.screwdriver") {
                    // The helper installs exactly these bundled tools, so their metadata
                    // describes what runs once the helper reports them ready.
                    if let bundled = tunnelManager.bundledRuntimeStatus {
                        RuntimeMetadataView(status: bundled)
                    }

                    Divider()

                    ToolPathRow(label: "wg", path: tunnelManager.environment.wgPath)
                    ToolPathRow(label: "wg-quick", path: tunnelManager.environment.wgQuickPath)
                    ToolPathRow(label: "wireguard-go", path: tunnelManager.environment.wireguardGoPath)
                    ToolPathRow(label: "awg", path: tunnelManager.environment.awgPath)
                    ToolPathRow(label: "awg-quick", path: tunnelManager.environment.awgQuickPath)
                    ToolPathRow(label: "amneziawg-go", path: tunnelManager.environment.amneziawgGoPath)

                    Divider()

                    HStack {
                        StatusIndicatorRow(
                            label: "Helper Tool",
                            isOK: tunnelManager.environment.helperInstalled,
                            okText: "Installed",
                            failText: "Not Installed"
                        )
                        Spacer()
                        StatusIndicatorRow(
                            label: "Binaries",
                            isOK: tunnelManager.environment.binariesInstalled,
                            okText: "Verified",
                            failText: "Not Ready"
                        )
                    }

                    Divider()

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                if tunnelManager.isLoading {
                                    ProgressView()
                                        .controlSize(.mini)
                                } else {
                                    Circle()
                                        .fill(tunnelManager.environment.isReady ? Color.green : Color.red)
                                        .frame(width: 8, height: 8)
                                }
                                Text(tunnelManager.isLoading
                                     ? (tunnelManager.setupStatus ?? "Setting up…")
                                     : (tunnelManager.environment.isReady ? "Environment Ready" : "Environment Not Ready"))
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(
                                        tunnelManager.isLoading ? .primary :
                                        (tunnelManager.environment.isReady ? Color.green : Color.red)
                                    )
                            }
                            if !tunnelManager.isLoading && !tunnelManager.environment.isReady {
                                Text("The helper installs verified tools bundled with the signed app. There is no download and no Homebrew dependency. Re-detect retries a failed installation.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Spacer()

                        HStack {
                            Button {
                                redetect()
                            } label: {
                                if isRedetecting {
                                    ProgressView()
                                        .controlSize(.small)
                                } else {
                                    Label("Re-detect", systemImage: "arrow.clockwise")
                                }
                            }
                            .buttonStyle(.bordered)
                            .disabled(isRedetecting || tunnelManager.isLoading)
                        }
                    }

                    if tunnelManager.isLoading && !logService.logEntries.isEmpty {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(logService.logEntries.suffix(6)) { entry in
                                Text(entry.line)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                        .padding(8)
                        .background(Color.black.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
                    }

                    if tunnelManager.helperRequiresApproval {
                        HStack {
                            Text("macOS requires approval before the privileged helper can run.")
                                .font(.caption)
                                .foregroundStyle(.orange)
                            Spacer()
                            Button {
                                tunnelManager.openHelperApprovalSettings()
                            } label: {
                                Label("Enable Helper", systemImage: "gear")
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                }

                // MARK: Config Storage
                SettingsSection(title: "Config Storage", systemImage: "folder") {
                    PathDisplayRow(label: "User Configs", path: AppPaths.userConfigDir.path)
                    PathDisplayRow(label: "Metadata", path: AppPaths.userMetadataDir.path)
                    PathDisplayRow(label: "Logs", path: AppPaths.userLogsDir.path)
                    PathDisplayRow(label: "Runtime Configs", path: AppPaths.runtimeConfigDir.path)

                    HStack {
                        Spacer()
                        Button {
                            NSWorkspace.shared.open(AppPaths.userRoot)
                        } label: {
                            Label("Reveal in Finder", systemImage: "folder")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                // MARK: Behavior
                SettingsSection(title: "Behavior", systemImage: "gearshape.2") {
                    Toggle(isOn: $launchAtLogin) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Launch at Login")
                                .font(.body)
                            Text(tunnelManager.systemSettings.requireAdminToDisableLaunchAtLogin
                                 ? "Start WireGuard Tunnels automatically when you log in. Turning this off requires administrator credentials."
                                 : "Start WireGuard Tunnels automatically when you log in.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                    .onChange(of: launchAtLogin) { _, newValue in
                        guard !newValue else {
                            applyLaunchAtLogin(true)
                            return
                        }
                        Task {
                            if await tunnelManager.authorizeDisablingLaunchAtLogin() {
                                applyLaunchAtLogin(false)
                            } else {
                                launchAtLogin = true
                            }
                        }
                    }

                    Divider()

                    if tunnelManager.currentUserIsAdministrator {
                        Toggle(isOn: Binding(
                            get: { tunnelManager.systemSettings.requireAdminToDisableLaunchAtLogin },
                            set: { setRequireAdminToDisableLaunchAtLogin($0) }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Require Administrator to Turn Off Launch at Login")
                                    .font(.body)
                                Text("Applies to every user of this Mac. Users can still change it in System Settings > General > Login Items.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .toggleStyle(.switch)

                        Divider()
                    }

                    Toggle(isOn: $launchInBackground) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Start in Background")
                                .font(.body)
                            Text("Don't open the dashboard window when WireTunnels starts. Open it from the menu bar icon or the Dock.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)

                    Divider()

                    Toggle(isOn: $showNotifications) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Show Notifications")
                                .font(.body)
                            Text("Notify when tunnels connect, disconnect, or encounter errors.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                    .onChange(of: showNotifications) { _, enabled in
                        Task {
                            let granted = await notificationService
                                .setNotificationsEnabled(enabled)
                            if enabled && !granted {
                                showNotifications = false
                            }
                        }
                    }

                    Divider()

                    Toggle(isOn: $hideDockIcon) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Hide Dock Icon")
                                .font(.body)
                            Text("Keep WireTunnels in the menu bar only, without a Dock icon.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                    .onChange(of: hideDockIcon) { _, hidden in
                        NSApp.setActivationPolicy(hidden ? .accessory : .regular)
                    }

                    Divider()

                    Toggle(isOn: $monochromeMenuBarIcon) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Monochrome Menu Bar Icon")
                                .font(.body)
                            Text("Use a black or white icon that matches the menu bar appearance. Connection status is shown by the icon shape.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                }

                // MARK: Notch
                SettingsSection(title: "Notch", systemImage: "rectangle.topthird.inset.filled") {
                    Toggle(isOn: $notchEnabled) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Show in the Notch")
                                .font(.body)
                            Text("On a MacBook with a notch, show the connection next to it while a tunnel is connected. Move the pointer to the notch to see every tunnel.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)

                    if notchEnabled {
                        Divider()

                        Toggle(isOn: $notchShowStats) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Show Statistics")
                                    .font(.body)
                                Text("Live download and upload speed and a traffic graph. When off, the notch shows only the connection status.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .toggleStyle(.switch)

                        Divider()

                        Toggle(isOn: $notchHoverOnly) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Only on Hover")
                                    .font(.body)
                                Text("Keep the notch untouched until you move the pointer to it.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .toggleStyle(.switch)
                    }
                }

                // MARK: Updates
                SettingsSection(title: "Updates", systemImage: "arrow.triangle.2.circlepath") {
                    Toggle(isOn: Binding(
                        get: { updaterService.automaticallyChecksForUpdates },
                        set: { updaterService.setAutomaticallyChecksForUpdates($0) }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Automatically Check for Updates")
                                .font(.body)
                            Text("Periodically check for new versions of WireTunnels in the background.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)

                    Divider()

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Check for Updates")
                                .font(.body)
                            Text("Check for a new version now, even when automatic checks are off.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Check Now") {
                            updaterService.checkForUpdates()
                        }
                        .buttonStyle(.bordered)
                        .disabled(!updaterService.canCheckForUpdates)
                    }
                }

                // MARK: Advanced
                SettingsSection(title: "Advanced", systemImage: "terminal") {
                    Toggle(isOn: $showRawOutput) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Show Raw wg Output")
                                .font(.body)
                            Text("Display raw command output in the Log view for debugging.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)

                    Divider()

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Reset App Data")
                                .font(.body.weight(.medium))
                                .foregroundStyle(.red)
                            Text("Removes all tunnels, preferences, and cached data. This cannot be undone.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        Spacer()

                        Button(role: .destructive) {
                            showingResetConfirm = true
                        } label: {
                            Label("Reset…", systemImage: "exclamationmark.triangle")
                        }
                        .buttonStyle(.bordered)
                        .tint(.red)
                    }
                }

                // MARK: About
                SettingsSection(title: "About", systemImage: "info.circle") {
                    HStack(spacing: 16) {
                        Image("FMLogo")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 72, height: 48)
                            .accessibilityLabel("FMDigitech logo")

                        VStack(alignment: .leading, spacing: 5) {
                            Text("WireTunnels")
                                .font(.body.weight(.semibold))

                            Text(appVersionDescription)
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            if let websiteURL = Self.websiteURL {
                                Link(destination: websiteURL) {
                                    HStack(spacing: 4) {
                                        Text("Created by FMDigitech")
                                        Image(systemName: "arrow.up.right")
                                            .font(.caption2)
                                    }
                                }
                                .font(.subheadline.weight(.medium))
                            }
                        }

                        Spacer()
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Help us improve WireTunnels")
                            .font(.subheadline.weight(.semibold))
                        Text("These buttons open GitHub in your browser with the page already filled in. You review it and send it with your own account. Only the app version, macOS version and Mac type are included, never a tunnel, key or address.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        HStack(spacing: 8) {
                            Button {
                                openURL(FeedbackReport.url(.problem))
                            } label: {
                                Label("Report a problem", systemImage: "ladybug")
                            }
                            Button {
                                openURL(FeedbackReport.url(.idea))
                            } label: {
                                Label("Suggest an idea", systemImage: "lightbulb")
                            }
                            Button {
                                openURL(FeedbackLinks.repository)
                            } label: {
                                Label("Star on GitHub", systemImage: "star")
                            }
                        }
                    }
                }
            }
            .padding(20)
            .environment(\.settingsCategory, category)
        }
        .navigationTitle("Settings")
        .confirmationDialog(
            "Reset All App Data?",
            isPresented: $showingResetConfirm,
            titleVisibility: .visible
        ) {
            Button("Reset", role: .destructive) {
                resetAppData()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All tunnels and preferences will be permanently deleted.")
        }
        .task {
            await tunnelManager.loadSystemSettings()
            guard showNotifications else { return }
            let granted = await notificationService.setNotificationsEnabled(true)
            if !granted {
                showNotifications = false
            }
        }
        .alert("WireTunnels Error", isPresented: managerErrorBinding) {
            Button("OK") {
                tunnelManager.errorMessage = nil
            }
        } message: {
            Text(tunnelManager.errorMessage ?? "")
        }
    }

    private func redetect() {
        isRedetecting = true
        Task {
            await tunnelManager.redetectEnvironment()
            isRedetecting = false
        }
    }

    private func applyLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            // SMAppService can fail if the app hasn't been launched from /Applications yet.
            // The @AppStorage value will still reflect intent; the user can retry by toggling.
            LogService.shared.error("Launch at login \(enabled ? "enable" : "disable") failed: \(error.localizedDescription)")
        }
    }

    private func setRequireAdminToDisableLaunchAtLogin(_ enabled: Bool) {
        Task {
            do {
                try await tunnelManager.updateRequireAdminToDisableLaunchAtLogin(enabled)
            } catch {
                tunnelManager.errorMessage = error.localizedDescription
            }
        }
    }

    private func resetAppData() {
        Task {
            if launchAtLogin, !(await tunnelManager.authorizeDisablingLaunchAtLogin()) { return }
            try? await SMAppService.mainApp.unregister()
            guard await tunnelManager.resetUserData() else { return }
            launchAtLogin = false
            showNotifications = false
            showRawOutput = false
            hideDockIcon = false
            launchInBackground = false
            monochromeMenuBarIcon = false
            notchEnabled = false
            notchShowStats = true
            notchHoverOnly = false
            NSApp.setActivationPolicy(.regular)
        }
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

    private static let websiteURL = URL(string: "https://fmdigitech.com")

    private var appVersionDescription: String {
        let version = Bundle.main.object(
            forInfoDictionaryKey: "CFBundleShortVersionString"
        ) as? String ?? "—"
        return "Version \(version)"
    }
}

// MARK: - Supporting Views

/// The categories of the Settings screen. Each existing section belongs to exactly one.
private enum SettingsCategory: String, CaseIterable, Identifiable {
    case behavior = "Behavior", monitoring = "Monitoring", tools = "Tools", storage = "Storage"
    case notch = "Notch", updates = "Updates", advanced = "Advanced", about = "About"
    var id: String { rawValue }

    var sectionTitle: String {
        switch self {
        case .tools: return "WireGuard Tools"
        case .storage: return "Config Storage"
        default: return rawValue
        }
    }
}

private struct SettingsCategoryKey: EnvironmentKey {
    static let defaultValue: SettingsCategory? = nil
}

private extension EnvironmentValues {
    var settingsCategory: SettingsCategory? {
        get { self[SettingsCategoryKey.self] }
        set { self[SettingsCategoryKey.self] = newValue }
    }
}

private struct SettingsSection<Content: View>: View {
    let title: String
    let systemImage: String
    @ViewBuilder let content: Content
    @Environment(\.settingsCategory) private var category

    var body: some View {
        if category == nil || category?.sectionTitle == title {
            card
        }
    }

    private var card: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .foregroundStyle(.tint)
                Text(title)
                    .font(.headline)
            }

            VStack(alignment: .leading, spacing: 12) {
                content
            }
            .padding(14)
            .background(Color.secondary.opacity(0.07), in: RoundedRectangle(cornerRadius: 10))
        }
    }
}

private struct RuntimeMetadataView: View {
    let status: WireGuardRuntimeStatus

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            PathDisplayRow(label: "Runtime", path: status.versionSummary)
            PathDisplayRow(label: "Source", path: status.source)
            PathDisplayRow(label: "Architecture", path: status.architectureSummary)

            ForEach(status.artifacts) { artifact in
                HStack {
                    Text(artifact.name)
                        .font(.system(.caption, design: .monospaced).weight(.medium))
                        .frame(width: 100, alignment: .leading)
                    Text(artifact.revision)
                        .font(.system(.caption2, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                }
            }

            if let error = status.errorMessage {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
    }
}

private struct ToolPathRow: View {
    let label: String
    let path: String?

    var body: some View {
        HStack(spacing: 0) {
            Text(label)
                .font(.system(.body, design: .monospaced).weight(.medium))
                .frame(width: 120, alignment: .leading)

            if let path {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.caption)
                    Text(path)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
            } else {
                HStack(spacing: 6) {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.red)
                        .font(.caption)
                    Text("Not found")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

private struct StatusIndicatorRow: View {
    let label: String
    let isOK: Bool
    let okText: String
    let failText: String

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: isOK ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(isOK ? .green : .red)
            Text("\(label): \(isOK ? okText : failText)")
                .font(.subheadline)
        }
    }
}

private struct PathDisplayRow: View {
    let label: String
    let path: String

    var body: some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .frame(width: 120, alignment: .leading)

            Text(path)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.primary)
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
    }
}
