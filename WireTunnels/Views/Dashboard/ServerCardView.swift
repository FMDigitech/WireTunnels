import AppKit
import Combine
import SwiftUI

/// The card of one installed server (ROADMAP-PIATTAFORMA.md 1.3): what the server knows, read
/// through the tunnel, and the container's maintenance over SSH, without a terminal.
struct ServerCardView: View {
    @StateObject private var model: ServerCardModel
    @EnvironmentObject private var tunnelManager: TunnelManager
    @State private var section: Section = .overview
    @ObservedObject private var inbox = ServerLinkInbox.shared

    enum Section: String, CaseIterable, Identifiable {
        case overview = "Overview", network = "Network", activity = "Activity", diagnosis = "Diagnosis", maintenance = "Maintenance"
        var id: String { rawValue }
    }

    init(record: ServerRecord, onChange: @escaping (ServerRecord) -> Void, onRemove: @escaping (ServerRecord) -> Void) {
        _model = StateObject(wrappedValue: ServerCardModel(record: record, onChange: onChange, onRemove: onRemove))
    }

    private var tunnel: Tunnel? { tunnelManager.tunnels.first { $0.name == model.record.tunnelName } }
    private var tunnelActive: Bool { tunnel?.isActive == true }

    /// What this Mac can open: a person sees the overview; an invited administrator also what
    /// happens and why it does not connect. The network's settings are the owner's, and
    /// maintenance needs SSH.
    private var sections: [Section] {
        if model.record.isMember { return [.overview] }
        return model.record.isOwner ? Section.allCases : Section.allCases.filter { $0 != .maintenance && $0 != .network }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Picker("Section", selection: $section) {
                ForEach(sections) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .opacity(model.record.isMember ? 0 : 1)
            .frame(maxWidth: 540)

            if let issue = model.record.setupIssue {
                Notice(tone: .warn, title: "The setup did not finish",
                       message: "\(issue). wtd is installed: Maintenance works over SSH. This goes away once this Mac reaches the server through the tunnel")
            }
            if model.needsSudoPassword { SudoPrompt(model: model) }
            if let activity = model.activity {
                HStack(spacing: 8) { ProgressView().controlSize(.small); Text(activity + "…").font(.callout) }
            }
            if let error = model.error { Notice(tone: .bad, title: "This did not work", message: error) }
            if let notice = model.notice { Notice(tone: .good, title: notice) }

            switch section {
            case .overview: OverviewSection(model: model, tunnel: tunnel, tunnelActive: tunnelActive) {
                section = .diagnosis
                Task { await model.diagnose(tunnels: tunnelManager) }
            }
            case .network: NetworkAccessSection(model: model, tunnelActive: tunnelActive)
            case .activity: ActivitySection(model: model, tunnelActive: tunnelActive)
            case .diagnosis: DiagnosisSection(model: model, tunnel: tunnel, tunnelActive: tunnelActive)
            case .maintenance: MaintenanceSection(model: model, tunnelActive: tunnelActive)
            }
        }
        .task(id: tunnelActive) {
            // Read the server now and every 15 seconds while the card is on screen; look for a
            // new wtd once the version is known.
            var checked = false
            while !Task.isCancelled {
                await model.refresh(tunnelActive: tunnelActive)
                if !checked, case .online = model.overview { checked = true; await model.checkForUpdates() }
                try? await Task.sleep(nanoseconds: 15_000_000_000)
            }
        }
        .task {
            // The machine and the container every 30 seconds, over SSH.
            while !Task.isCancelled {
                await model.refreshMonitor()
                try? await Task.sleep(nanoseconds: 30_000_000_000)
            }
        }
        .onDisappear { model.forgetSudoPassword() }
        .sheet(isPresented: Binding(get: { inbox.request != nil && !model.record.isMember }, set: { if !$0 { inbox.request = nil } })) {
            AddDeviceSheet(model: model, tunnelActive: tunnelActive, initialCode: inbox.request)
        }
    }
}

// MARK: - Overview

private struct OverviewSection: View {
    @ObservedObject var model: ServerCardModel
    let tunnel: Tunnel?
    let tunnelActive: Bool
    let showMaintenance: () -> Void
    @EnvironmentObject private var tunnelManager: TunnelManager
    @State private var leaving = false

    private var record: ServerRecord { model.record }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            banner
            MetricGrid(minimum: 150) {
                Metric(label: "Reached at", value: record.plan.endpointHost, note: "UDP \(record.plan.listenPort)")
                Metric(label: "Network", value: record.plan.networkName, note: record.plan.subnet)
                Metric(label: "Server in the VPN", value: record.serverAddress, note: "API on port \(ServerSetup.apiPort)")
                if case .online(let health, let devices) = model.overview {
                    Metric(label: "Devices", value: "\(devices.filter(\.online).count) of \(devices.count)", note: "connected now")
                    Metric(label: "wtd", value: health.version, note: health.status == "ok" ? "healthy" : health.status)
                }
            }
            if !record.isMember {
                if record.hasSSH && !record.isLocal { PublicAddressBlock(model: model) }
                LetSomeoneInBlock(model: model, tunnelActive: tunnelActive)
            }
            if record.hasSSH, model.updateAvailable, let latest = model.updateStatus?.latest {
                Notice(tone: .info, title: "wtd \(latest) is available", message: "Update it from Maintenance: a backup is made first, and it goes back by itself if something fails")
            }
            if let person = record.memberOf {
                Notice(tone: .info, title: "You are a member of \(record.plan.networkName) as \(person)",
                       message: "You see and manage only your own devices. The server and the other devices are managed by its administrators")
                Button("Leave this server…") { leaving = true }.controlSize(.small)
                    .confirmationDialog("Leave \(record.plan.networkName)?", isPresented: $leaving) {
                        Button("Leave", role: .destructive) { Task { await model.forgetOnThisMac(tunnels: tunnelManager) } }
                    } message: {
                        Text("Removes the tunnel and your access from this Mac. Ask the server's owner to revoke this device too.")
                    }
            } else if !record.hasSSH {
                Notice(tone: .info, title: "You administer \(record.plan.networkName) through the tunnel",
                       message: "You add devices and people, and suspend devices other than the owner's and other administrators'. Revoking, disabling people, administrators, the network's settings and the server machine are the owner's")
                Button("Leave this server…") { leaving = true }.controlSize(.small)
                    .confirmationDialog("Leave \(record.plan.networkName)?", isPresented: $leaving) {
                        Button("Leave", role: .destructive) { Task { await model.forgetOnThisMac(tunnels: tunnelManager) } }
                    } message: {
                        Text("Removes the tunnel and your access from this Mac. Ask the server's owner to revoke this device too.")
                    }
            } else {
                MonitorBlock(model: model)
            }
            if case .online = model.overview {} else if !record.isMember {
                Notice(tone: .info, title: "Devices appear when this Mac reaches wtd",
                       message: "Devices, access requests and people are read through the tunnel to the server. Connect the tunnel; if it is on and the server does not answer, open Diagnosis")
            }
            if case .online(_, let devices) = model.overview {
                DeviceList(model: model, devices: devices, tunnelActive: tunnelActive)
                if !record.isMember {
                    AdministratorsBlock(model: model, tunnelActive: tunnelActive)
                    PeopleBlock(model: model, tunnelActive: tunnelActive)
                }
            }
            if record.hasSSH { VStack(alignment: .leading, spacing: 6) {
                if record.isLocal {
                    InfoRow(label: "Runs on", value: "This Mac, in Docker Desktop")
                } else {
                    InfoRow(label: "SSH", value: "\(record.target.user)@\(record.target.host):\(record.target.port)", monospaced: true)
                }
                InfoRow(label: "Tunnel on this Mac", value: record.tunnelName)
                InfoRow(label: "Installed", value: record.installedAt.formatted(date: .abbreviated, time: .shortened))
                InfoRow(label: "Image", value: record.image, monospaced: true)
            } }
        }
    }

    @ViewBuilder
    private var banner: some View {
        switch model.overview {
        case .loading:
            SummaryBanner(tone: .neutral, title: "Reading the server", detail: "Through the tunnel \(record.tunnelName)")
        case .tunnelOff where record.tunnelName.isEmpty:
            SummaryBanner(tone: .warn, title: "This Mac has no tunnel to the server",
                          detail: "The setup stopped before adding this Mac. Check the container in Maintenance, or remove the server and set it up again")
        case .tunnelOff:
            SummaryBanner(tone: .neutral, title: "Connect to see the server",
                          detail: "The server's state is read through the tunnel \(record.tunnelName), which is off") {
                if let tunnel {
                    Button("Connect") { Task { await tunnelManager.connectTunnel(tunnel) } }.buttonStyle(.borderedProminent)
                }
            }
        case .unreachable(let reason):
            VStack(alignment: .leading, spacing: 8) {
                SummaryBanner(tone: .bad, title: "The server does not answer through the tunnel", detail: reason) {
                    Button("Diagnose") {
                        showMaintenance()
                        if record.hasSSH { Task { await model.checkContainer() } }
                    }
                }
                HStack(spacing: 4) {
                    Text("wtd may be stopped, or WireGuard traffic may not reach the server.").font(.callout).foregroundStyle(.secondary)
                    Link("What to check", destination: ServerGuide.connectionProblems.url).font(.callout)
                }
            }
        case .online(let health, let devices):
            let online = devices.filter(\.online).count
            SummaryBanner(tone: health.status == "ok" ? .good : .warn,
                          title: health.status == "ok" ? "The server is running" : "The server is running with problems",
                          detail: "wtd \(health.version) · \(online) of \(devices.count) device\(devices.count == 1 ? "" : "s") connected") {
                Button("Refresh") { Task { await model.refresh(tunnelActive: tunnelActive) } }
            }
        }
    }
}

private struct DeviceList: View {
    @ObservedObject var model: ServerCardModel
    let devices: [ServerCardModel.Device]
    let tunnelActive: Bool
    @State private var revoking: ServerCardModel.Device?
    @State private var adding = false
    @State private var replacing: ServerCardModel.Device?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                PaneSectionHeader(title: "Devices", note: model.record.isOwner || model.record.isMember
                    ? "Add phones and computers, suspend a device to pause it, revoke it to shut it out for good"
                    : "Add phones and computers, suspend a device to pause it. Revoking, and the owner's devices, are the owner's; another administrator's are theirs")
                InfoButton(title: "Devices",
                           text: "A device is connected when its last handshake with the server is less than three minutes old: WireGuard renews it every two minutes while traffic flows. Traffic counts since wtd last started",
                           guide: ServerGuide.access.url)
                Spacer()
                Button("Add a device…") { adding = true }.disabled(model.activity != nil)
            }
            ForEach(devices) { device in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Circle().fill(device.online ? Color.green : Color.secondary.opacity(0.35)).frame(width: 8, height: 8)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(device.peer.name).font(.callout.weight(.medium))
                            if device.isThisMac { Text("this Mac").font(.caption).foregroundStyle(.secondary) }
                            if device.peer.state != "active" { Text(device.peer.state).font(.caption).foregroundStyle(.orange) }
                        }
                        Text(detail(device)).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(device.peer.address).font(.caption.monospaced()).foregroundStyle(.secondary)
                    let rights = DeviceRights(device.peer, owner: model.record.isOwner, member: model.record.isMember, mine: model.record.peerID)
                    if !device.isThisMac && rights.any {
                        Menu {
                            if !rights.suspendOrResume {
                                EmptyView()
                            } else if device.peer.state == "suspended" {
                                Button("Resume") { Task { await model.changeDevice(device, action: "resume", tunnelActive: tunnelActive) } }
                            } else {
                                Button("Suspend") { Task { await model.changeDevice(device, action: "suspend", tunnelActive: tunnelActive) } }
                            }
                            if rights.revoke {
                                Button("Replace…") { replacing = device }
                                    .help("A new QR code or file for \(device.peer.name), then the old one is revoked")
                                Button("Revoke…", role: .destructive) { revoking = device }
                            }
                        } label: { Image(systemName: "ellipsis.circle") }
                        .menuStyle(.borderlessButton).fixedSize()
                        .disabled(model.activity != nil)
                        .help(rights.revoke ? "Suspend, resume or revoke \(device.peer.name)" : "Suspend or resume \(device.peer.name)")
                    }
                }
                .padding(.vertical, 2)
            }
        }
        .sheet(isPresented: $adding) { AddDeviceSheet(model: model, tunnelActive: tunnelActive) }
        .sheet(item: $replacing) { device in AddDeviceSheet(model: model, tunnelActive: tunnelActive, replacing: device) }
        .confirmationDialog("Revoke \(revoking?.peer.name ?? "")?", isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } })) {
            Button("Revoke", role: .destructive) {
                if let device = revoking { Task { await model.changeDevice(device, action: "revoke", tunnelActive: tunnelActive) } }
            }
        } message: {
            Text("The device is disconnected now and can never connect again with its key. Its address stays reserved for a while. This cannot be undone: to let it back, add it again.")
        }
    }

    private func detail(_ device: ServerCardModel.Device) -> String {
        guard let stats = device.stats, let last = stats.lastHandshake else { return "Never connected since wtd started" }
        let when = last.formatted(.relative(presentation: .named))
        let down = ByteCountFormatter.string(fromByteCount: Int64(clamping: stats.txBytes), countStyle: .file)
        let up = ByteCountFormatter.string(fromByteCount: Int64(clamping: stats.rxBytes), countStyle: .file)
        return "Last handshake \(when) · ↓ \(down) ↑ \(up)"
    }
}

// MARK: - Maintenance

private struct MaintenanceSection: View {
    @ObservedObject var model: ServerCardModel
    let tunnelActive: Bool
    @EnvironmentObject private var tunnelManager: TunnelManager
    @State private var confirmsUninstall = false
    @State private var confirmsForget = false
    @State private var confirmsUpdate = false
    @State private var following = false

    private var idle: Bool { model.activity == nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            container
            PortBlock(model: model)
            update
            RecoveryKitBlock(model: model)
            logs
            removal
        }
        .task(id: following) {
            while following && !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                if following && model.activity == nil { await model.loadLogs() }
            }
        }
    }

    private var container: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                PaneSectionHeader(title: "Container", note: model.record.isLocal ? "Read from Docker Desktop on this Mac"
                                  : "Read over SSH as \(model.record.target.user)@\(model.record.target.host)")
                InfoButton(title: "Container",
                           text: model.record.isLocal
                               ? "wtd runs in a Docker container in Docker Desktop, with its files in \(LocalServer.directory). These actions work even when the tunnel is down"
                               : "wtd runs in a Docker container in \(ServerSetup.directory). These actions use SSH with this Mac's key, so they work even when the tunnel is down. If the server asks for a sudo password, it stays in memory while this card is open",
                           guide: ServerGuide.connectionProblems.url)
            }
            if let c = model.container {
                HStack(spacing: 8) {
                    Circle().fill(c.isRunning ? (c.isHealthy ? Color.green : Color.orange) : Color.red).frame(width: 8, height: 8)
                    Text(c.isRunning ? (c.isHealthy ? "Running and healthy" : "Running: \(c.status)") : "Stopped: \(c.status)").font(.callout)
                }
            }
            HStack(spacing: 8) {
                Button("Check") { Task { await model.checkContainer() } }
                Button("Restart wtd") { Task { await model.restart(tunnelActive: tunnelActive) } }
                    .help("Devices lose the connection for a few seconds, then reconnect by themselves")
            }
            .disabled(!idle)
        }
    }

    @ViewBuilder
    private var update: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    PaneSectionHeader(title: "Version", note: model.updateStatus?.current.map { "wtd \($0) on the server" })
                    InfoButton(title: "Updates",
                               text: "WireTunnels asks the image registry for the newest wtd of this server's channel and pins it by its digest. Before offering it, it checks that this app can manage that version, that the server has room for it and reaches the registry. The update makes a verified backup first and goes back to the current version by itself if the new one does not start",
                               guide: ServerGuide.connectionProblems.url)
                }
                Spacer()
                if model.checkingUpdates { ProgressView().controlSize(.small) }
                Button("Check for updates") { Task { await model.checkForUpdates() } }.disabled(model.checkingUpdates || !idle)
            }
            if let status = model.updateStatus {
                if let latest = status.latest, status.available {
                    Text("wtd \(latest) is available").font(.callout.weight(.medium))
                } else if status.current != nil {
                    Text("wtd is up to date").font(.callout).foregroundStyle(.secondary)
                }
                ForEach(Array(status.checks.enumerated()), id: \.offset) { _, check in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        switch check {
                        case .ok(let t): Circle().fill(Color.green).frame(width: 7, height: 7); Text(t).font(.caption)
                        case .warn(let t): Circle().fill(Color.orange).frame(width: 7, height: 7); Text(t).font(.caption)
                        case .fail(let t): Circle().fill(Color.red).frame(width: 7, height: 7); Text(t).font(.caption)
                        }
                    }
                }
            }
            if model.updateAvailable {
                Button(model.updateStatus?.latest.map { "Update to wtd \($0)" } ?? "Update wtd") { confirmsUpdate = true }
                    .buttonStyle(.borderedProminent).disabled(!idle)
                    .confirmationDialog("Update wtd on \(model.record.hostLabel)?", isPresented: $confirmsUpdate) {
                        Button("Update") { Task { await model.update(tunnelActive: tunnelActive) } }
                    } message: {
                        Text("To \(model.updateTarget). A verified backup is made first; if the new version does not start, wtd goes back to the current one with its data. Devices lose the connection for up to a minute.")
                    }
            }
        }
        .task { if model.updateStatus == nil { await model.checkForUpdates() } }
    }

    private var logs: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                PaneSectionHeader(title: "Log", note: "The last 200 lines of wtd, newest first. Secrets never reach the log")
                Spacer()
                if model.logsLoaded {
                    Toggle("Follow", isOn: $following).toggleStyle(.checkbox)
                        .help("Read the log again every 5 seconds while this card is open")
                }
                Button(model.logsLoaded ? "Refresh" : "Show the log") { Task { await model.loadLogs() } }.disabled(!idle)
            }
            if model.logsLoaded {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        ForEach(model.logs.reversed()) { line in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(line.time?.formatted(date: .omitted, time: .standard) ?? "").foregroundStyle(.tertiary)
                                Text(line.message).foregroundStyle(line.isProblem ? Color.orange : Color.primary)
                                Text(line.details).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
                            }
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                }
                .frame(height: 220)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    private var removal: some View {
        VStack(alignment: .leading, spacing: 10) {
            PaneSectionHeader(title: "Remove")
            HStack(spacing: 8) {
                Button("Uninstall the server…", role: .destructive) { confirmsUninstall = true }
                Button("Forget on this Mac only…") { confirmsForget = true }
                    .help("For a server that is already gone: removes only the tunnel and the token on this Mac")
            }
            .disabled(!idle)
        }
        .confirmationDialog("Uninstall wtd from \(model.record.hostLabel)?", isPresented: $confirmsUninstall) {
            Button("Uninstall", role: .destructive) { Task { await model.uninstall(tunnels: tunnelManager) } }
        } message: {
            Text("This deletes:\n" + ServerSetup.uninstallPreview(model.record).map { "• " + (model.record.isLocal ? LocalServer.localize($0) : $0) }.joined(separator: "\n")
                 + "\n\nEvery device on this server loses its connection. Docker and the rest of the machine stay as they are. Save a recovery kit first if you may want this server back.")
        }
        .confirmationDialog("Forget the server on \(model.record.hostLabel)?", isPresented: $confirmsForget) {
            Button("Forget", role: .destructive) { Task { await model.forgetOnThisMac(tunnels: tunnelManager) } }
        } message: {
            Text("Removes the tunnel \(model.record.tunnelName) and the access token from this Mac. Nothing changes on the server.")
        }
    }
}

private struct SudoPrompt: View {
    @ObservedObject var model: ServerCardModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Notice(tone: .info, title: "The server asks for the sudo password of \(model.record.target.user)",
                   message: "Docker needs root on this server. The password stays in memory while this card is open and is never saved")
            HStack(spacing: 8) {
                SecureField("Password", text: $model.sudoPassword).textFieldStyle(.roundedBorder).frame(maxWidth: 240)
                    .onSubmit { Task { await model.submitSudoPassword() } }
                Button("Continue") { Task { await model.submitSudoPassword() } }
                    .buttonStyle(.borderedProminent).disabled(model.sudoPassword.isEmpty)
                Button("Cancel") { model.cancelSudoPassword() }
            }
        }
    }
}

// MARK: - Monitor

/// The machine and wtd's container: system, uptime, CPU, memory, disk, restarts.
private struct MonitorBlock: View {
    @ObservedObject var model: ServerCardModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                PaneSectionHeader(title: "Monitor", note: model.record.isLocal ? "wtd's container, every 30 seconds" : "Over SSH, every 30 seconds")
                InfoButton(title: "Monitor",
                           text: "The machine is read without administrator rights. The container's use needs them: it updates by itself when the server asks for no password, otherwise on request. CPU is the share of all cores; memory is what the system cannot free",
                           guide: ServerGuide.connectionProblems.url)
            }
            if let problem = model.monitorProblem { Text(problem).font(.caption).foregroundStyle(.orange) }
            if let h = model.host {
                Text(h.os.isEmpty ? "Linux \(h.kernel)" : "\(h.os) · kernel \(h.kernel)").font(.callout)
                MetricGrid(minimum: 130) {
                    Metric(label: "Up for", value: uptimeText(h.uptime), note: h.load.isEmpty ? nil : "load " + h.load.map { String(format: "%.2f", $0) }.joined(separator: " "))
                    Metric(label: "CPU", value: h.cpuBusy.map { "\($0)%" } ?? "–", note: "\(h.cpus) core\(h.cpus == 1 ? "" : "s")")
                    Metric(label: "Memory", value: h.memUsedPercent.map { "\($0)%" } ?? "–",
                           note: "of " + ByteCountFormatter.string(fromByteCount: h.memTotalKB * 1024, countStyle: .memory))
                    Metric(label: "Disk", value: h.diskUsedPercent.map { "\($0)%" } ?? "–",
                           note: "of " + ByteCountFormatter.string(fromByteCount: h.diskTotalKB * 1024, countStyle: .file))
                }
            } else if model.monitorProblem == nil {
                HStack(spacing: 6) { ProgressView().controlSize(.small); Text("Reading the server…").font(.caption).foregroundStyle(.secondary) }
            }
            if let c = model.containerStats {
                Text("wtd's container").font(.callout.weight(.medium)).padding(.top, 4)
                MetricGrid(minimum: 130) {
                    Metric(label: "Running for", value: c.startedAt.map { uptimeText(Date().timeIntervalSince($0)) } ?? "–",
                           note: c.restarts == 0 ? "no restarts" : "\(c.restarts) restart\(c.restarts == 1 ? "" : "s")")
                    Metric(label: "CPU", value: c.cpuPercent.map { String(format: "%.1f%%", $0) } ?? "–")
                    Metric(label: "Memory", value: c.memory.split(separator: "/").first.map { $0.trimmingCharacters(in: .whitespaces) } ?? "–",
                           note: c.memPercent.map { String(format: "%.1f%% of the machine", $0) })
                    Metric(label: "Network", value: c.network.isEmpty ? "–" : c.network, note: "received / sent")
                }
            } else if model.containerStatsNeedPassword {
                Button("Show the container's use") { Task { await model.loadContainerStats() } }.disabled(model.activity != nil)
            }
        }
    }
}

// MARK: - Diagnosis

private struct DiagnosisSection: View {
    @ObservedObject var model: ServerCardModel
    let tunnel: Tunnel?
    let tunnelActive: Bool
    @EnvironmentObject private var tunnelManager: TunnelManager

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .firstTextBaseline) {
                PaneSectionHeader(title: "Diagnosis", note: "Every link from this Mac to wtd, in order. Nothing is changed unless you press a fix")
                Spacer()
                Button(model.diagnosis.isEmpty ? "Run" : "Run again") { Task { await model.diagnose(tunnels: tunnelManager) } }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.activity != nil || model.diagnosis.contains { $0.result == .running })
            }
            VStack(spacing: 0) {
                ForEach(Array(model.diagnosis.enumerated()), id: \.element.id) { index, step in
                    if index > 0 { Divider() }
                    row(step)
                }
            }
            .padding(.horizontal, 12)
            .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 10))
            .opacity(model.diagnosis.isEmpty ? 0 : 1)
            Link("What each check means", destination: ServerGuide.connectionProblems.url).font(.callout)
        }
        .task { if model.diagnosis.isEmpty { await model.diagnose(tunnels: tunnelManager) } }
    }

    private func row(_ step: DiagnosisStep) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Group {
                switch step.result {
                case .running: ProgressView().controlSize(.mini)
                case .ok: Circle().fill(Color.green)
                case .warn: Circle().fill(Color.orange)
                case .fail: Circle().fill(Color.red)
                case .waiting, .skipped: Circle().fill(Color.secondary.opacity(0.35))
                }
            }
            .frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 2) {
                Text(step.title).font(.callout.weight(.medium))
                if let detail = detail(step.result) {
                    Text(detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                switch step.fix {
                case .connectTunnel?:
                    if let tunnel { Button("Connect") { Task { await tunnelManager.connectTunnel(tunnel); await model.diagnose(tunnels: tunnelManager) } }.controlSize(.small) }
                case .restartWTD?:
                    Button("Restart wtd") { Task { await model.restart(tunnelActive: tunnelActive); await model.diagnose(tunnels: tunnelManager) } }.controlSize(.small)
                case .usePort(let port)?:
                    Button("Use UDP \(String(port)) on this Mac") { Task { await model.useServerPort(port, tunnels: tunnelManager); await model.diagnose(tunnels: tunnelManager) } }.controlSize(.small)
                case nil: EmptyView()
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 8)
    }

    private func detail(_ result: DiagnosisStep.Result) -> String? {
        switch result {
        case .waiting: return nil
        case .running: return "Checking…"
        case .ok(let t), .warn(let t), .fail(let t): return t
        case .skipped(let t): return "Skipped: " + t
        }
    }
}

// MARK: - Recovery kit

/// wtd's encryption key and a backup in one file, sealed with a passphrase, to rebuild the server
/// elsewhere. The file is saved where the user chooses; the passphrase is never stored.
private struct RecoveryKitBlock: View {
    @ObservedObject var model: ServerCardModel
    @State private var asking = false
    @State private var passphrase = ""
    @State private var repeated = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                PaneSectionHeader(title: "Recovery kit", note: "The encryption key and a backup in one file, protected by your passphrase")
                InfoButton(title: "Recovery kit",
                           text: "wtd encrypts its data with a key that stays on the server: if the server is lost, so are its networks and devices. The kit holds that key and a verified backup, sealed with a passphrase you choose. Keep it somewhere safe, away from the server. To use it, set up a new server and choose Restore from a recovery kit. Devices revoked after the kit was made come back: make a new kit after big changes",
                           guide: ServerGuide.recoveryKit.url)
            }
            Button("Save a recovery kit…") { passphrase = ""; repeated = ""; asking = true }
                .disabled(model.activity != nil)
        }
        .sheet(isPresented: $asking) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Save a recovery kit").font(.title3.weight(.semibold))
                Text("Choose a passphrase of at least \(RecoveryKit.minimumPassphrase) characters. Without it the kit cannot be opened, by anyone: WireTunnels does not keep it. wtd stops for a few seconds while the backup is written.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                SecureField("Passphrase", text: $passphrase).textFieldStyle(.roundedBorder)
                SecureField("Passphrase again", text: $repeated).textFieldStyle(.roundedBorder)
                if !repeated.isEmpty && repeated != passphrase {
                    Text("The two passphrases differ").font(.caption).foregroundStyle(.orange)
                }
                HStack {
                    Button("Cancel") { asking = false }
                    Spacer()
                    Button("Continue") {
                        let secret = passphrase
                        asking = false
                        passphrase = ""; repeated = ""
                        Task { await model.makeRecoveryKit(passphrase: secret) }
                    }
                    .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                    .disabled(passphrase.count < RecoveryKit.minimumPassphrase || passphrase != repeated)
                }
            }
            .padding(24)
            .frame(width: 420)
        }
        .onChange(of: model.kitData) { _, data in
            guard let data else { return }
            model.kitData = nil
            let panel = NSSavePanel()
            let day = Date().formatted(.iso8601.year().month().day())
            panel.nameFieldStringValue = "WireTunnels \(model.record.plan.networkName) \(day).\(RecoveryKit.fileExtension)"
            panel.message = "Keep the recovery kit somewhere safe, away from the server"
            guard panel.runModal() == .OK, let url = panel.url else {
                model.notice = nil
                model.error = "The recovery kit was not saved"
                return
            }
            do {
                try data.write(to: url, options: [.atomic])
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                model.notice = "Recovery kit saved: \(url.lastPathComponent)"
            } catch {
                model.error = "The recovery kit could not be saved: \(error.localizedDescription)"
            }
        }
    }
}

// MARK: - Activity

/// Who did what on this network, from wtd's audit log.
private struct ActivitySection: View {
    @ObservedObject var model: ServerCardModel
    let tunnelActive: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                PaneSectionHeader(title: "Activity", note: "Every change on this network: who made it and when. wtd keeps it with its data")
                Spacer()
                Button("Refresh") { Task { await model.loadActivity(tunnelActive: tunnelActive) } }
            }
            if let problem = model.activityProblem { Text(problem).font(.caption).foregroundStyle(.orange) }
            if model.activityEvents.isEmpty && model.activityProblem == nil {
                Text("Nothing yet.").font(.callout).foregroundStyle(.secondary)
            }
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(model.activityEvents) { event in
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Circle().fill(event.failed ? Color.orange : Color.secondary.opacity(0.4)).frame(width: 6, height: 6)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.summary + (event.failed ? " (\(event.outcome))" : "")).font(.callout)
                            Text("by \(event.who)").font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                        Spacer()
                        Text(event.at.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 6)
                    Divider()
                }
            }
        }
        .task { await model.loadActivity(tunnelActive: tunnelActive) }
    }
}

// MARK: - Network access

/// What the network's devices reach, changed after the setup. wtd applies it at once.
private struct NetworkAccessSection: View {
    @ObservedObject var model: ServerCardModel
    let tunnelActive: Bool
    @EnvironmentObject private var tunnelManager: TunnelManager
    @State private var access = ServerAccess()
    @State private var prefixes = ""
    @State private var confirming = false
    @State private var endpoint = ""

    private var edited: ServerAccess {
        var a = access
        a.homePrefixes = prefixes.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return a
    }

    private var problem: String? {
        var plan = model.record.plan
        plan.access = edited
        return plan.problem
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                PaneSectionHeader(title: "What devices can reach", note: "For the whole network \(model.record.plan.networkName)")
                InfoButton(title: "What devices can reach",
                           text: "wtd changes its firewall at once. Internet and the home network also change what each device sends into the tunnel: this Mac is updated by WireTunnels, phones and other computers need a new configuration (Replace in their menu)",
                           guide: ServerGuide.access.url)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("Address devices use").font(.callout.weight(.medium))
                HStack {
                    TextField("vpn.example.org or 203.0.113.7", text: $endpoint).textFieldStyle(.roundedBorder).frame(maxWidth: 280)
                    if let ip = model.publicAddress, ip != endpoint { Button("Use \(ip)") { endpoint = ip }.controlSize(.small) }
                    Button("Save address") { Task { await model.setEndpoint(endpoint.trimmingCharacters(in: .whitespaces)) } }
                        .disabled(!ServerSetup.isHost(endpoint) || endpoint == model.record.plan.endpointHost || !tunnelActive || model.activity != nil)
                }
                if isPrivateHost(endpoint) {
                    Text("Private address: devices connect only from the server's network.").font(.caption).foregroundStyle(.orange)
                }
            }
            Divider()
            Toggle("Internet through the server", isOn: $access.internet)
            Toggle("Home network behind the server", isOn: $access.homeNetwork)
            if access.homeNetwork {
                TextField("192.168.1.0/24", text: $prefixes).textFieldStyle(.roundedBorder).frame(maxWidth: 280).padding(.leading, 20)
            }
            Toggle("Devices see each other", isOn: $access.peerToPeer)
            if let problem { Text(problem).font(.caption).foregroundStyle(.orange) }
            if ClientConfigUpdate.needsNewConfigs(old: model.record.plan.access, new: edited) {
                Notice(tone: .info, title: "Other devices will need a new configuration",
                       message: "This Mac is updated by WireTunnels. Phones and other computers keep their old routes until you use Replace in their menu")
            }
            HStack {
                Spacer()
                Button("Save") { confirming = true }
                    .buttonStyle(.borderedProminent)
                    .disabled(problem != nil || edited == model.record.plan.access || !tunnelActive || model.activity != nil)
            }
            if !tunnelActive { Text("Connect the tunnel to change the network.").font(.caption).foregroundStyle(.secondary) }
        }
        .toggleStyle(.checkbox)
        .onAppear {
            access = model.record.plan.access
            prefixes = access.homePrefixes.joined(separator: ", ")
            endpoint = model.record.plan.endpointHost
        }
        .confirmationDialog("Change what devices reach on \(model.record.plan.networkName)?", isPresented: $confirming) {
            Button("Change") { Task { await model.changeAccess(edited, tunnels: tunnelManager) } }
        } message: {
            Text("wtd applies it now. If this Mac's tunnel changes, it reconnects for a moment.")
        }
    }
}

// MARK: - Let someone in

/// The one place to let someone in: a device that gets a configuration, or a Mac with
/// WireTunnels that sent its request link, which can also become another administrator. It stays
/// on the card when the tunnel is off, so a link received by message always has somewhere to go.
private struct LetSomeoneInBlock: View {
    @ObservedObject var model: ServerCardModel
    let tunnelActive: Bool
    @State private var code = ""
    @State private var addingDevice = false

    private var online: Bool {
        if case .online = model.overview { return true }
        return false
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                PaneSectionHeader(title: "Let someone in", note: model.record.isOwner ? "A phone, a Mac, or another administrator" : "A phone or a Mac")
                InfoButton(title: "Let someone in",
                           text: "A Mac with WireTunnels makes its own key and sends you a request link. Paste it here, ask the person to read the fingerprint aloud or in person, and type it: the device exists only if it matches, and after three wrong tries the request is refused. Then send back the answer link",
                           guide: ServerGuide.access.url)
            }
            if !online {
                Text("Connect the tunnel to this server to let someone in.").font(.caption).foregroundStyle(.orange)
            }

            way(icon: "iphone", title: "A phone, or a computer without WireTunnels",
                detail: "You make the configuration here and hand it over as a QR code or a file") {
                Button("Add a device…") { addingDevice = true }.disabled(!online || model.activity != nil)
            }
            Divider()

            way(icon: "laptopcomputer", title: "A Mac with WireTunnels",
                detail: "On their Mac: Server, Join a server. Paste here the request link they send you, then choose what they get") { EmptyView() }
            HStack {
                TextField("wiretunnels://join/…", text: $code).textFieldStyle(.roundedBorder)
                    .accessibilityLabel("Their request link")
                    .onSubmit { review(code) }
                Button("Review…") { review(code) }
                    .disabled(!online || JoinRequestCode.parse(code) == nil || model.activity != nil)
            }
            if let hint = CodeHint.requestField(code) {
                Text(hint).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if online { ForEach(model.requests) { pending($0) } }
            if let answer = model.answerCode, let parsed = JoinAnswerCode.parse(answer) { send(parsed) }
            if model.record.isOwner {
                Divider()
                way(icon: "person.badge.key", title: "Another administrator",
                    detail: "Same steps as a Mac with WireTunnels: they send you their request link, you paste it above and choose Another administrator. They manage devices and people from their Mac, without SSH; removing them stays yours") { EmptyView() }
            }
        }
        .padding(12)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 10))
        .task(id: online) {
            guard online else { return }
            await model.loadRequests()
            await model.loadPersons()
        }
        .sheet(isPresented: $addingDevice) { AddDeviceSheet(model: model, tunnelActive: tunnelActive) }
        // A link clicked while the tunnel is off stays in the field after its window is closed.
        .onReceive(ServerLinkInbox.shared.$request.compactMap { $0 }) { text in
            if !tunnelActive { code = JoinRequestCode.parse(text)?.link ?? text }
        }
    }

    private func way<Action: View>(icon: String, title: String, detail: String, @ViewBuilder action: () -> Action) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon).foregroundStyle(.secondary).frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.callout.weight(.medium))
                Text(detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            action()
        }
    }

    /// Opens the same window as a clicked request link.
    private func review(_ text: String) {
        guard online, let request = JoinRequestCode.parse(text) else { return }
        ServerLinkInbox.shared.request = request.text
        code = ""
    }

    private func pending(_ request: WTDAccessRequest) -> some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(request.name) is waiting for you").font(.callout.weight(.medium))
                Text("Expires \(request.expiresAt.formatted(.relative(presentation: .named)))" + (request.attempts > 0 ? " · \(request.attempts) wrong fingerprint\(request.attempts == 1 ? "" : "s")" : ""))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button("Review…") { review(JoinRequestCode(v: 1, name: request.name, key: request.publicKey).text) }
                .buttonStyle(.borderedProminent)
            Button("Reject", role: .destructive) { Task { await model.rejectRequest(request) } }
        }
        .disabled(model.activity != nil)
        .padding(.leading, 32)
    }

    /// The last answer, until Done: closing the window that made it does not lose it.
    @ViewBuilder
    private func send(_ answer: JoinAnswerCode) -> some View {
        Notice(tone: .good, title: "Send this answer link back to the Mac that asked",
               message: answer.member == nil
                ? "It holds no secret. They click it, or paste it in Join a server"
                : "It holds \(answer.member?.administrator == true ? "administrator access" : "the person's access"), which works only from their Mac: send it privately. They click it, or paste it in Join a server")
        Text(answer.link).font(.caption.monospaced()).textSelection(.enabled).lineLimit(3)
        HStack {
            Button("Copy the answer link") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(answer.link, forType: .string)
            }
            Button("Done") { model.answerCode = nil }
        }
    }
}

// MARK: - Administrators

/// Who manages this network, and removing them.
private struct AdministratorsBlock: View {
    @ObservedObject var model: ServerCardModel
    let tunnelActive: Bool
    @State private var removing: WTDToken?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            PaneSectionHeader(title: "Administrators",
                              note: model.record.isOwner ? "Who can manage this network" : "Invited administrators, managed by the owner. The owners are not listed here")
            ForEach(model.administrators) { administrator in
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(administrator.name).font(.callout)
                            if administrator.id == model.record.tokenID { Text("this Mac").font(.caption).foregroundStyle(.secondary) }
                        }
                        Text((administrator.owner ? "Owner, added over SSH" : "Invited, works only from their Mac")
                             + " · expires \(administrator.expiresAt.formatted(date: .abbreviated, time: .omitted))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if model.record.isOwner && administrator.id != model.record.tokenID {
                        Button("Remove…", role: .destructive) { removing = administrator }
                            .controlSize(.small).disabled(model.activity != nil)
                    }
                }
            }
        }
        .task { await model.loadAdministrators() }
        .confirmationDialog("Remove \(removing?.name ?? "") as administrator?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            if let administrator = removing {
                Button("Remove administrator rights", role: .destructive) {
                    Task { await model.removeAdministrator(administrator, device: false, tunnelActive: tunnelActive) }
                }
                if administrator.peerID != nil {
                    Button("Remove and revoke their Mac", role: .destructive) {
                        Task { await model.removeAdministrator(administrator, device: true, tunnelActive: tunnelActive) }
                    }
                }
            }
        } message: {
            Text(removing?.owner == true
                 ? "This owner's access stops working now. With their SSH access they can add the server again."
                 : "Their access to manage stops now. Revoke their Mac too if they should no longer connect.")
        }
    }
}

// MARK: - People (T8)

/// The persons owning devices of this network; disabling one revokes its access and devices.
private struct PeopleBlock: View {
    @ObservedObject var model: ServerCardModel
    let tunnelActive: Bool
    @State private var disabling: WTDPerson?

    var body: some View {
        if !model.persons.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                PaneSectionHeader(title: "People", note: "Each person manages only their own devices")
                ForEach(model.persons) { person in
                    HStack {
                        Text(person.name).font(.callout)
                        if person.state != "active" { Text("disabled").font(.caption).foregroundStyle(.secondary) }
                        Spacer()
                        if model.record.isOwner && person.state == "active" {
                            Button("Disable…", role: .destructive) { disabling = person }.controlSize(.small)
                        }
                    }
                }
            }
            .confirmationDialog("Disable \(disabling?.name ?? "")?", isPresented: Binding(get: { disabling != nil }, set: { if !$0 { disabling = nil } })) {
                Button("Disable", role: .destructive) {
                    if let p = disabling { Task { await model.disablePerson(p, tunnelActive: tunnelActive) } }
                }
            } message: {
                Text("Every device and access of this person is revoked now. This cannot be undone: to let them back, they join again as a new person.")
            }
        }
    }
}

// MARK: - WireGuard port

/// The UDP port WireGuard listens on, changed over SSH: the container, the firewall and this
/// Mac's tunnel follow; other devices need a new configuration.
private struct PortBlock: View {
    @ObservedObject var model: ServerCardModel
    @EnvironmentObject private var tunnelManager: TunnelManager
    @State private var port: Int?
    @State private var confirming = false

    private var current: Int { model.record.plan.listenPort }
    private var problem: String? {
        guard let port, port != current else { return nil }
        return ServerSetup.portProblem(port, current: current, others: [])
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                PaneSectionHeader(title: "WireGuard port", note: "UDP \(current), with \(current + 1)-\(current + 9) kept for more networks")
                InfoButton(title: "WireGuard port",
                           text: "Devices send WireGuard traffic to this UDP port. Changing it moves wtd, the ports the container publishes and the firewall WireTunnels opened, all over SSH. This Mac's tunnel follows by itself; phones and other computers keep the old port and cannot connect until you use Replace on each of them. A router or cloud firewall in front of the server must forward the new port",
                           guide: ServerGuide.udpPort.url)
            }
            HStack(spacing: 8) {
                TextField(String(current), value: $port, format: .number.grouping(.never))
                    .textFieldStyle(.roundedBorder).frame(width: 96)
                Button("Change port…") { confirming = true }
                    .disabled(model.activity != nil || port == nil || port == current || problem != nil)
            }
            if let problem {
                Text(problem).font(.caption).foregroundStyle(.red)
            }
        }
        .confirmationDialog("Move WireGuard to UDP \(port.map(String.init) ?? "")?", isPresented: $confirming) {
            Button("Change port", role: .destructive) {
                if let port { Task { await model.setListenPort(port, tunnels: tunnelManager); self.port = nil } }
            }
        } message: {
            Text("Devices lose the connection for a few seconds. This Mac is moved to the new port; every other device cannot connect until you use Replace on it. Forward UDP \(port.map(String.init) ?? "") on the router in front of the server instead of \(current).")
        }
    }
}

// MARK: - Public address

/// The address the Internet sees the server with, found by the server itself, and whether new
/// devices use it. A private address works only from the server's network.
private struct PublicAddressBlock: View {
    @ObservedObject var model: ServerCardModel
    @State private var confirming = false

    var body: some View {
        let current = model.record.plan.endpointHost
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text("Devices reach the server at \(current):\(model.record.plan.listenPort)").font(.callout)
                InfoButton(title: "Address devices use",
                           text: "Every QR code, file and answer code carries this address. A private address (10.x, 172.16-31.x, 192.168.x) works only from the server's network or through another VPN to it. To connect from anywhere, use the public address and forward UDP \(model.record.plan.listenPort) on the router in front of the server to it. The server finds its public address by asking api.ipify.org (or ifconfig.me)",
                           guide: ServerGuide.reachFromOutside.url)
            }
            if let ip = model.publicAddress {
                if ip != current {
                    Notice(tone: isPrivateHost(current) ? .warn : .info,
                           title: isPrivateHost(current) ? "Devices outside the server's network cannot connect" : "The server's public address is \(ip)",
                           message: "The server is reachable from the Internet at \(ip). Use it for new devices, and forward UDP \(model.record.plan.listenPort) on the router in front of the server to it. This Mac keeps the address it uses now")
                    Button("Use \(ip) for devices") { confirming = true }.disabled(model.activity != nil)
                } else {
                    Text("This is the server's public address. Make sure UDP \(model.record.plan.listenPort) is forwarded to the server.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            } else if model.publicAddressChecked {
                Text("The server did not find a public address: it may have no Internet access, or no curl or wget.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .confirmationDialog("Use \(model.publicAddress ?? "") for devices?", isPresented: $confirming) {
            Button("Use it") { if let ip = model.publicAddress { Task { await model.setEndpoint(ip) } } }
        } message: {
            Text("New devices and answer codes will connect to \(model.publicAddress ?? ""):\(model.record.plan.listenPort). Forward that UDP port on the router to the server. Devices already set up keep their address until you use Replace.")
        }
    }
}
