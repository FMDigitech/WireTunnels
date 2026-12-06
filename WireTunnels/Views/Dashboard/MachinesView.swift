import AppKit
import SwiftUI

/// The user's SSH hosts and the devices on the local network, with Wake-on-LAN and SSH forwards.
struct MachinesView: View {
    @ObservedObject var manager: MachinesManager
    @ObservedObject var devTools: DevToolsManager

    private enum MachinesTab: String, CaseIterable, Identifiable {
        case hosts = "SSH Hosts", network = "Local Network"
        var id: String { rawValue }
    }

    @State private var tab: MachinesTab = .hosts

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text("My Machines").font(.title2.bold())
                Text("The hosts in ~/.ssh/config and the devices on this network. Nothing is contacted until you press a button.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            TabStrip(tabs: MachinesTab.allCases, selection: $tab)
            if let message = manager.message { Notice(tone: .info, title: "My Machines", message: message) }
            if tab == .hosts { hosts } else { network }
        }
        .padding()
        .background(Color(nsColor: .windowBackgroundColor))
        .task { await manager.load() }
    }

    // MARK: SSH hosts

    private var hosts: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Button("Check Which Are Up") { Task { await manager.checkHosts() } }
                    .disabled(manager.isChecking || manager.hosts.isEmpty)
                if manager.isChecking { ProgressView().controlSize(.small) }
                Spacer()
            }
            if manager.hosts.isEmpty {
                EmptyPane(icon: "terminal", title: "No SSH hosts",
                          message: "Hosts you name in ~/.ssh/config appear here.")
            } else {
                List(manager.hosts) { host in hostRow(host) }
                    .scrollContentBackground(.hidden)
            }
        }
    }

    private func hostRow(_ host: SSHHost) -> some View {
        let forwards = devTools.data.sshTunnels.filter { $0.host == host.alias || $0.host == host.hostName }
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(host.alias).font(.body.weight(.semibold))
                    Text(verbatim: "\(host.user.map { "\($0)@" } ?? "")\(host.hostName):\(host.port)\(host.jump.map { " via \($0)" } ?? "")")
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 8)
                statusPill(manager.status[host.alias])
                if let mac = manager.macs[host.alias] {
                    Button("Wake") { manager.wake(name: host.alias, mac: mac) }
                        .help("Send a Wake-on-LAN packet to \(mac), learned while this host was on your network")
                }
                if SSHTunnelCommand.isValidHost(host.alias) {
                    Button("Open") { open(host.alias) }.help("Run ssh \(host.alias) in Terminal")
                }
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString("ssh \(host.alias)", forType: .string)
                } label: {
                    Label("Copy command", systemImage: "doc.on.doc").labelStyle(.iconOnly)
                }
                .help("Copy “ssh \(host.alias)”")
            }
            ForEach(forwards) { forward in
                let state = devTools.state(of: forward.id)
                let running = state != .stopped
                HStack(spacing: 8) {
                    Image(systemName: "arrow.left.arrow.right").foregroundStyle(.secondary)
                    Text("Forward “\(forward.name)”").font(.caption)
                    Spacer()
                    Button(running ? "Stop" : "Start") {
                        if running { devTools.stopSSH(forward.id) } else { devTools.startSSH(forward.id) }
                    }
                    .controlSize(.small)
                }
            }
        }
        .padding(.vertical, 3)
    }

    @ViewBuilder
    private func statusPill(_ status: MachinesManager.Status?) -> some View {
        switch status {
        case nil: EmptyView()
        case .checking: ProgressView().controlSize(.small)
        case .throughJump:
            StatusPill(text: "Via jump host", showsIcon: false).help("It cannot be checked directly from here.")
        case .checked(.answers): StatusPill(text: "Up", tone: .good)
        case .checked(.refuses): StatusPill(text: "Up, SSH closed", tone: .warn)
        case .checked(.noAnswer): StatusPill(text: "No answer", tone: .neutral)
        }
    }

    private func open(_ alias: String) {
        guard let url = URL(string: "ssh://\(alias)") else { return }
        NSWorkspace.shared.open(url)
    }

    /// A machine that is off does not appear on the network: the saved ones are woken from here.
    @ViewBuilder
    private var savedMachines: some View {
        if !devTools.data.wakeTargets.isEmpty {
            Card {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Saved for Wake-on-LAN").font(.headline)
                    ForEach(devTools.data.wakeTargets) { target in
                        HStack {
                            Text(target.name).lineLimit(1)
                            Text(verbatim: target.macAddress).font(.caption).foregroundStyle(.secondary)
                            Spacer()
                            Button("Wake") { devTools.wake(target) }.controlSize(.small)
                            if devTools.lastWake?.id == target.id {
                                Text(devTools.lastWake?.succeeded == true ? "Sent" : "Not sent").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    // MARK: Local network

    private var network: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Button("Scan Network") { Task { await manager.scan() } }.disabled(manager.isScanning)
                if manager.isScanning { ProgressView().controlSize(.small) }
                Text("Sends one small packet to each address of your local network. Do it only on networks you are allowed to.")
                    .font(.caption).foregroundStyle(.secondary)
                Spacer()
            }
            savedMachines
            if manager.devices.isEmpty {
                EmptyPane(icon: "network", title: "No devices known yet",
                          message: "Devices this Mac has talked to appear here; a scan finds the others that answer.")
            } else {
                List(manager.devices) { device in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(device.name ?? device.ip).lineLimit(1)
                            Text(verbatim: "\(device.ip) · \(device.mac) · \(device.interface)")
                                .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                        Spacer(minLength: 8)
                        Button("Wake") { manager.wake(name: device.name ?? device.ip, mac: device.mac) }
                        if devTools.data.wakeTargets.contains(where: { MagicPacket.normalizedMAC($0.macAddress) == device.mac }) {
                            StatusPill(text: "Saved", tone: .good, showsIcon: false)
                        } else {
                            Button("Save") {
                                devTools.saveWakeTarget(WakeTarget(name: device.name ?? device.ip, macAddress: device.mac,
                                                                   checkAddress: device.ip))
                            }
                            .help("Keep it in Developer Tools › Wake-on-LAN, to wake it when it is off")
                        }
                    }
                    .padding(.vertical, 2)
                }
                .scrollContentBackground(.hidden)
            }
        }
    }
}
