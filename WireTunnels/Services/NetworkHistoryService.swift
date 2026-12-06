import Combine
import Foundation
import SystemConfiguration

/// Reads the current network from macOS. Local state only: nothing is sent.
enum NetworkFactsReader {
    static func read(wifiName: String?, ownInterfaces: Set<String>) -> NetworkFacts? {
        guard let physical = PhysicalNetworkSnapshot.readSystem() else { return nil }
        let name = physical.primaryInterfaceName
        let link: NetworkFacts.Link = name.map { physical.wifiInterfaces.contains($0) ? .wifi : .ethernet } ?? .none
        let dns = (value("State:/Network/Global/DNS")?["ServerAddresses"] as? [String]) ?? []
        let addresses = Dictionary(NetworkConflictScanner.interfaces().map { ($0.name, $0.addresses) },
                                   uniquingKeysWith: { first, _ in first })
        return NetworkFacts(link: link, interface: name, wifiName: link == .wifi ? wifiName : nil,
                            address: physical.primaryIPv4Address, router: name.flatMap(router(on:)),
                            dnsServers: link == .none ? [] : dns, vpns: NetworkFacts.vpns(in: addresses),
                            ownInterfaces: ownInterfaces)
    }

    private static func value(_ key: String) -> [String: Any]? {
        SCDynamicStoreCopyValue(nil, key as CFString) as? [String: Any]
    }

    /// The router of one physical interface, also when a VPN is the primary service.
    static func router(on interface: String) -> String? {
        if let global = value("State:/Network/Global/IPv4"), global["PrimaryInterface"] as? String == interface {
            return global["Router"] as? String
        }
        let keys = SCDynamicStoreCopyKeyList(nil, "State:/Network/Service/[^/]+/IPv4" as CFString) as? [String] ?? []
        return keys.lazy.compactMap { value($0) }
            .first { $0["InterfaceName"] as? String == interface }?["Router"] as? String
    }
}

/// "This Network": what the Mac is connected to now, and what changed. The history stays on this
/// Mac and is recorded only while the app runs.
@MainActor
final class NetworkHistoryManager: ObservableObject {
    struct RouterCheck: Equatable {
        let medianMs: Double?
        let lossPercent: Int
        var text: String {
            guard let medianMs else { return "Does not answer ping" }
            return String(format: "%.0f ms", medianMs) + (lossPercent == 0 ? "" : ", \(lossPercent)% lost")
        }
    }

    struct State {
        /// A tunnel is connecting or disconnecting: the network is in between two states.
        let busy: Bool
        let ownInterfaces: Set<String>
        let wifiName: String?
    }

    @Published private(set) var facts: NetworkFacts?
    @Published private(set) var events: [NetworkEvent] = []
    /// The last VPN outside WireTunnels that dropped, until one comes back or the user dismisses it.
    @Published private(set) var lostVPN: NetworkEvent?
    @Published private(set) var routerCheck: RouterCheck?
    @Published private(set) var isCheckingRouter = false
    @Published private(set) var storageError: String?
    var onVPNLost: ((NetworkEvent) -> Void)?

    private let store: RecoverableJSONStore<[NetworkEvent]>
    private var state: () -> State = { State(busy: false, ownInterfaces: [], wifiName: nil) }
    private var committed: NetworkFacts?
    private var candidate: NetworkFacts?
    private var sampling: Task<Void, Never>?

    init(file: URL = AppPaths.userMetadataDir.appendingPathComponent("networkHistory.json")) {
        store = RecoverableJSONStore(file: file, emptyValue: [])
    }

    func start(state: @escaping () -> State) {
        self.state = state
        do { events = try store.load() }
        catch { storageError = "The network history could not be read: \(error.localizedDescription)" }
        sampling?.cancel()
        sampling = Task { [weak self] in
            while !Task.isCancelled {
                self?.sample()
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    /// A change is recorded once two readings in a row agree, so a network that is still settling
    /// (DHCP, a tunnel installing its routes) is not written down step by step.
    func sample() {
        let state = state()
        guard let current = NetworkFactsReader.read(wifiName: state.wifiName, ownInterfaces: state.ownInterfaces) else { return }
        if facts != current { facts = current }
        let settled = current == candidate
        candidate = current
        guard let previous = committed else {
            if !state.busy { committed = current }
            return
        }
        guard settled, !state.busy, previous != current else { return }
        committed = current
        if previous.router != current.router { routerCheck = nil }
        let changes = NetworkFacts.events(from: previous, to: current, at: Date())
        record(changes)
        if changes.contains(where: { $0.kind == .vpnUp }) { lostVPN = nil }
        if let lost = changes.first(where: { $0.kind == .vpnDown }) {
            lostVPN = lost
            onVPNLost?(lost)
        }
    }

    func record(_ new: [NetworkEvent]) {
        guard !new.isEmpty else { return }
        events = NetworkEvent.adding(new, to: events)
        save()
    }

    func record(_ event: TunnelEvent) {
        let kind: NetworkEvent.Kind
        let title: String
        switch event.kind {
        case .connected, .reconnect: (kind, title) = (.tunnelUp, "\(event.tunnelName) connected")
        case .disconnected: (kind, title) = (.tunnelDown, "\(event.tunnelName) disconnected")
        case .error: (kind, title) = (.tunnelProblem, "\(event.tunnelName): problem")
        case .handshake: return
        }
        record([NetworkEvent(time: event.time, kind: kind, title: title, detail: event.detail)])
    }

    func clear() {
        events = []
        lostVPN = nil
        save()
    }

    func dismissLostVPN() { lostVPN = nil }

    /// Pings the router four times. Only when asked.
    func checkRouter() async {
        guard !isCheckingRouter, let router = facts?.router else { return }
        isCheckingRouter = true
        defer { isCheckingRouter = false }
        let replies = await Task.detached {
            PingService.measureLatency(host: router, count: 4, timeoutSeconds: 6)
        }.value.sorted()
        routerCheck = RouterCheck(medianMs: replies.isEmpty ? nil : replies[replies.count / 2],
                                  lossPercent: max(0, 4 - replies.count) * 25)
    }

    private func save() {
        do {
            try store.save(events)
            storageError = nil
        } catch {
            storageError = "The network history could not be saved: \(error.localizedDescription)"
        }
    }
}
