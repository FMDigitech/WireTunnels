import SwiftUI

/// What this Mac is connected to, and what changed while the app was running.
struct ThisNetworkView: View {
    @ObservedObject var manager: NetworkHistoryManager
    @EnvironmentObject var tunnelManager: TunnelManager
    @State private var confirmingClear = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text("This Network").font(.title2.bold())
                Text("What this Mac is connected to, and what changed. Recorded while WireTunnels runs and kept on this Mac only.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            if let lost = manager.lostVPN {
                HStack(alignment: .top) {
                    Notice(tone: .bad, title: lost.title,
                           message: "\(lost.detail), at \(Format.clock(lost.time)). Its traffic may now use the normal network.")
                    Button("Dismiss") { manager.dismissLostVPN() }
                }
            }
            if let message = manager.storageError { Notice(tone: .warn, title: "History", message: message) }
            if let facts = manager.facts { now(facts) } else { ProgressView("Reading…") }
            history
        }
        .padding()
        .background(Color(nsColor: .windowBackgroundColor))
        .task { manager.sample() }
    }

    private func now(_ facts: NetworkFacts) -> some View {
        Card {
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                row("Network", facts.networkName + (facts.interface.map { " (\($0))" } ?? ""))
                if facts.link == .wifi && facts.wifiName == nil {
                    row("", "Allow Location access to see the Wi-Fi name.")
                }
                row("This Mac", facts.address ?? "No address")
                GridRow {
                    Text("Router").foregroundStyle(.secondary)
                    HStack(spacing: 10) {
                        Text(facts.router ?? "None").textSelection(.enabled)
                        if manager.isCheckingRouter {
                            ProgressView().controlSize(.small)
                        } else if let check = manager.routerCheck {
                            Text(check.text).foregroundStyle(.secondary)
                        }
                        if facts.router != nil {
                            Button("Measure") { Task { await manager.checkRouter() } }
                                .controlSize(.small).disabled(manager.isCheckingRouter)
                        }
                    }
                }
                row("DNS", facts.dnsServers.isEmpty ? "None" : facts.dnsServers.joined(separator: ", "))
                row("Your tunnels", tunnelNames)
                row("Other VPNs", facts.externalVPNs.isEmpty ? "None"
                    : facts.externalVPNs.map { "\($0.interface) · \($0.address)" }.joined(separator: ", "))
                row("Profile", tunnelManager.activeNetworkProfileName ?? "None")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func row(_ title: String, _ value: String) -> some View {
        GridRow {
            Text(title).foregroundStyle(.secondary)
            Text(value).textSelection(.enabled)
        }
    }

    private var tunnelNames: String {
        let active = tunnelManager.tunnels.filter(\.isActive).map(\.name)
        return active.isEmpty ? "None connected" : active.joined(separator: ", ")
    }

    private var history: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("History").font(.headline)
                Spacer()
                Button("Clear History") { confirmingClear = true }.disabled(manager.events.isEmpty)
            }
            if manager.events.isEmpty {
                EmptyPane(icon: "clock", title: "Nothing yet",
                          message: "Tunnel connections and drops, network, DNS and VPN changes appear here.")
            } else {
                List(manager.events) { event in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: icon(event.kind)).foregroundStyle(color(event.kind)).frame(width: 18)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(event.title)
                            if !event.detail.isEmpty {
                                Text(event.detail).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                            }
                        }
                        Spacer(minLength: 8)
                        Text(event.time.formatted(date: .abbreviated, time: .standard))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                .scrollContentBackground(.hidden)
            }
        }
        .confirmationDialog("Clear the network history?", isPresented: $confirmingClear) {
            Button("Clear History", role: .destructive) { manager.clear() }
            Button("Cancel", role: .cancel) {}
        }
    }

    private func icon(_ kind: NetworkEvent.Kind) -> String {
        switch kind {
        case .tunnelUp: return "checkmark.circle"
        case .tunnelDown: return "circle.slash"
        case .tunnelProblem: return "exclamationmark.triangle"
        case .network: return "wifi"
        case .dns: return "globe"
        case .vpnUp: return "lock.shield"
        case .vpnDown: return "lock.open"
        case .recovery: return "arrow.clockwise"
        }
    }

    private func color(_ kind: NetworkEvent.Kind) -> Color {
        switch kind {
        case .tunnelUp, .vpnUp: return .green
        case .tunnelProblem, .vpnDown: return .red
        case .recovery: return .orange
        case .tunnelDown, .network, .dns: return .secondary
        }
    }
}
