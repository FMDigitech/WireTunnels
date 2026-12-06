import AppKit
import SwiftUI

/// The two questions at the top of Network Doctor.
struct CheckupSection: View {
    @ObservedObject var manager: NetworkCheckupManager
    @EnvironmentObject var tunnelManager: TunnelManager
    @AppStorage("publicIPCheckURL") private var publicIPAddress = ""
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            connectivityCard
            protectionCard
        }
    }

    private var connectivityCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                header("Why is the network not working?",
                       note: "Checks the network, the router, DNS and the Internet. Pings your router and fetches Apple's test page (captive.apple.com).",
                       running: manager.isCheckingConnectivity) {
                    copied = false
                    Task {
                        await manager.checkConnectivity(wifiName: tunnelManager.currentWiFiName, tunnels: tunnelManager.tunnels)
                    }
                }
                steps(manager.connectivity)
                if let date = manager.connectivityDate {
                    HStack {
                        Button("Copy Report") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(ConnectivityCheckup.report(manager.connectivity, date: date),
                                                           forType: .string)
                            copied = true
                        }
                        Text(copied ? "Copied. It includes your local addresses." : "Checked \(Format.clock(date))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var protectionCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                header("Am I protected?",
                       note: "Reads where this Mac sends traffic and DNS questions right now. Sends nothing.",
                       running: manager.isCheckingProtection) {
                    Task {
                        await manager.checkProtection(wifiName: tunnelManager.currentWiFiName, tunnels: tunnelManager.tunnels)
                    }
                }
                steps(manager.protection)
                DisclosureGroup("Public IP (optional)") {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("WireTunnels has no server for this and picks none for you. Enter an https:// address you trust that answers with your IP address.")
                            .font(.caption).foregroundStyle(.secondary)
                        HStack {
                            TextField("https://…", text: $publicIPAddress)
                                .textFieldStyle(.roundedBorder)
                                .disableAutocorrection(true)
                            Button("Ask") { Task { await manager.checkPublicIP(address: publicIPAddress) } }
                                .disabled(publicIPAddress.isEmpty || manager.isCheckingPublicIP)
                        }
                        if let answer = manager.publicIP { Text(answer).font(.callout).textSelection(.enabled) }
                    }
                    .padding(.top, 4)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func header(_ title: String, note: String, running: Bool, action: @escaping () -> Void) -> some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(note).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button(action: action) {
                if running {
                    ProgressView().controlSize(.small)
                } else {
                    Text("Check")
                }
            }
            .disabled(running)
            .accessibilityLabel("Check: \(title)")
        }
    }

    @ViewBuilder
    private func steps(_ steps: [CheckStep]) -> some View {
        ForEach(steps) { step in
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: icon(step.state)).foregroundStyle(color(step.state)).frame(width: 16)
                    .accessibilityLabel(label(step.state))
                VStack(alignment: .leading, spacing: 1) {
                    Text("\(step.title): \(step.detail)").font(.callout).textSelection(.enabled)
                    if let advice = step.advice { Text(advice).font(.caption).foregroundStyle(.secondary) }
                }
            }
        }
    }

    private func icon(_ state: CheckStep.State) -> String {
        switch state {
        case .ok: return "checkmark.circle.fill"
        case .skipped: return "minus.circle"
        case .warning: return "exclamationmark.triangle.fill"
        case .failed: return "xmark.circle.fill"
        }
    }

    private func color(_ state: CheckStep.State) -> Color {
        switch state {
        case .ok: return .green
        case .skipped: return .secondary
        case .warning: return .orange
        case .failed: return .red
        }
    }

    private func label(_ state: CheckStep.State) -> String {
        switch state {
        case .ok: return "OK"
        case .skipped: return "Skipped"
        case .warning: return "Warning"
        case .failed: return "Failed"
        }
    }
}
