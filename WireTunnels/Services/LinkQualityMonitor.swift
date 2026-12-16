import Foundation
import Combine

struct TrafficPoint: Identifiable {
    let id = UUID()
    let time: Date
    let rxMbps: Double
    let txMbps: Double
}

struct TunnelEvent: Identifiable {
    enum Kind: String, CaseIterable {
        case connected = "Connected", handshake = "Handshake", reconnect = "Reconnect"
        case disconnected = "Disconnect", error = "Error"
    }
    let id = UUID()
    let time: Date
    let tunnelID: UUID
    let tunnelName: String
    let kind: Kind
    let detail: String
}

/// Keeps what the dashboard needs to answer "how is it doing, and when did it change":
/// optional latency/loss probes, a long traffic history and a per-tunnel event list.
/// Everything lives in memory only and is cleared when the app quits.
@MainActor
final class LinkQualityMonitor: ObservableObject {
    private static let defaultsKey = "monitoring.settings"
    private static let trafficSpacing: TimeInterval = 5
    private static let reconnectWindow: TimeInterval = 90
    private static let maxEvents = 500

    @Published private(set) var settings: MonitoringSettings
    @Published private(set) var probes: [UUID: [ProbeSample]] = [:]
    @Published private(set) var traffic: [UUID: [TrafficPoint]] = [:]
    @Published private(set) var events: [TunnelEvent] = []
    @Published private(set) var lastProbeAt: Date?
    /// Connected tunnels whose monitoring host is an IP their AllowedIPs do not carry; not probed, shown as not measured.
    @Published private(set) var hostOutsideTunnel: Set<UUID> = []

    /// Hands every new event to whoever keeps a history across launches.
    var onEvent: ((TunnelEvent) -> Void)?

    private let defaults: UserDefaults
    private var probeTask: Task<Void, Never>?
    private var activeTunnels: () -> [Tunnel] = { [] }
    private var known: [UUID: (active: Bool, handshake: Date?)] = [:]
    private var lastDisconnect: [UUID: Date] = [:]

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        if let data = defaults.data(forKey: Self.defaultsKey),
           let saved = try? JSONDecoder().decode(MonitoringSettings.self, from: data) {
            settings = saved
        } else {
            settings = MonitoringSettings()
        }
    }

    // MARK: Settings

    /// Saves valid settings and restarts the probe loop. Returns the reason when they are not valid.
    @discardableResult
    func apply(_ new: MonitoringSettings) -> String? {
        if let message = new.validationMessage { return message }
        settings = new
        defaults.set(try? JSONEncoder().encode(new), forKey: Self.defaultsKey)
        if !new.enabled { probes = [:] }
        restartProbing()
        return nil
    }

    /// Sets (or, with an empty host, clears) one tunnel's own monitoring host.
    @discardableResult
    func setHost(_ host: String, for tunnelID: UUID) -> String? {
        var new = settings
        let host = host.trimmingCharacters(in: .whitespaces)
        new.tunnelDestinations[tunnelID.uuidString] = host.isEmpty ? nil : host
        probes[tunnelID] = nil
        return apply(new)
    }

    /// Drops a deleted tunnel's own host so it does not linger in the saved settings.
    func forget(tunnelID: UUID) {
        guard settings.tunnelDestinations[tunnelID.uuidString] != nil else { return }
        var new = settings
        new.tunnelDestinations[tunnelID.uuidString] = nil
        apply(new)
    }

    // MARK: Recording

    /// Called with every tunnel list change; turns state changes into events.
    func observe(_ tunnels: [Tunnel]) {
        let now = Date()
        for tunnel in tunnels {
            let before = known[tunnel.id]
            known[tunnel.id] = (tunnel.isActive, tunnel.lastHandshake)
            guard let before else { continue }
            if tunnel.isActive && !before.active {
                let quick = lastDisconnect[tunnel.id].map { now.timeIntervalSince($0) < Self.reconnectWindow } ?? false
                add(tunnel, quick ? .reconnect : .connected, quick ? "Reconnected after a short interruption" : "Tunnel is up")
            } else if !tunnel.isActive && before.active {
                lastDisconnect[tunnel.id] = now
                add(tunnel, .disconnected, "Tunnel is down")
            } else if tunnel.isActive, let handshake = tunnel.lastHandshake, handshake != before.handshake {
                add(tunnel, .handshake, "Handshake completed")
            }
        }
        known = known.filter { entry in tunnels.contains { $0.id == entry.key } }
    }

    func recordError(_ tunnel: Tunnel, message: String) { add(tunnel, .error, message) }

    func recordTraffic(tunnelID: UUID, rxBytesPerSecond: Double, txBytesPerSecond: Double, at time: Date = Date()) {
        var points = traffic[tunnelID, default: []]
        if let last = points.last, time.timeIntervalSince(last.time) < Self.trafficSpacing { return }
        points.append(TrafficPoint(time: time, rxMbps: rxBytesPerSecond * 8 / 1_000_000,
                                   txMbps: txBytesPerSecond * 8 / 1_000_000))
        let cutoff = time.addingTimeInterval(-24 * 3600)
        if let first = points.first, first.time < cutoff { points.removeAll { $0.time < cutoff } }
        traffic[tunnelID] = points
    }

    private func add(_ tunnel: Tunnel, _ kind: TunnelEvent.Kind, _ detail: String) {
        let event = TunnelEvent(time: Date(), tunnelID: tunnel.id, tunnelName: tunnel.name, kind: kind, detail: detail)
        events.insert(event, at: 0)
        onEvent?(event)
        if events.count > Self.maxEvents { events.removeLast(events.count - Self.maxEvents) }
    }

    // MARK: Reading

    func events(for tunnelID: UUID) -> [TunnelEvent] { events.filter { $0.tunnelID == tunnelID } }

    func stats(for tunnelID: UUID, window: TimeInterval = 300) -> LinkQualityStats {
        let since = Date().addingTimeInterval(-window)
        return LinkQualityStats(samples: (probes[tunnelID] ?? []).filter { $0.time >= since })
    }

    /// Not measured unless monitoring is on and the tunnel has live probes, and not while the host
    /// ignores pings over a tunnel that still completes handshakes (that is not a poor link).
    func quality(for tunnel: Tunnel) -> QualityLevel {
        guard settings.enabled, tunnel.isActive, !hostIsSilent(tunnel) else { return .unmeasured }
        return settings.thresholds.level(for: stats(for: tunnel.id))
    }

    func hostIsSilent(_ tunnel: Tunnel) -> Bool {
        settings.enabled && tunnel.isActive && stats(for: tunnel.id).hostIsSilent(lastHandshake: tunnel.lastHandshake)
    }

    func probeSamples(for tunnelID: UUID, since: Date) -> [ProbeSample] {
        (probes[tunnelID] ?? []).filter { $0.time >= since }
    }

    func trafficPoints(for tunnelID: UUID, since: Date) -> [TrafficPoint] {
        (traffic[tunnelID] ?? []).filter { $0.time >= since }
    }

    // MARK: Probing

    func attach(activeTunnels: @escaping () -> [Tunnel]) {
        self.activeTunnels = activeTunnels
        restartProbing()
    }

    private func restartProbing() {
        probeTask?.cancel()
        guard settings.enabled else { probeTask = nil; return }
        probeTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.probeOnce()
                try? await Task.sleep(for: .seconds(self.settings.intervalSeconds))
            }
        }
    }

    private func probeOnce() async {
        // allowedIPs is set only for a host probed through the tunnel, the case where it may not be carried.
        let targets: [(UUID, String, String?, [String]?)] = activeTunnels().compactMap { tunnel in
            let destination = settings.destination(for: tunnel.id)
            if !destination.isEmpty {
                let bound = tunnel.interfaceName.flatMap { $0.hasPrefix("utun") ? $0 : nil }
                return (tunnel.id, destination, bound, tunnel.allowedIPs + tunnel.inventoryAllowedIPs)
            }
            guard let endpoint = tunnel.endpoint, let host = InterfaceMatcher.parseEndpoint(endpoint)?.host else { return nil }
            return (tunnel.id, host, nil, nil)
        }
        let results = await withTaskGroup(of: (UUID, Double?, Bool).self) { group in
            for (id, host, bound, allowedIPs) in targets {
                group.addTask {
                    await Task.detached {
                        if let allowedIPs,
                           MonitoringSettings.isOutside(PingService.ipv4Addresses(of: host), allowedIPs: allowedIPs) {
                            return (id, nil, true)
                        }
                        let replies = PingService.measureLatency(host: host, count: 1, timeoutSeconds: 2, boundInterface: bound)
                        return (id, replies.first, false)
                    }.value
                }
            }
            var collected: [(UUID, Double?, Bool)] = []
            for await result in group { collected.append(result) }
            return collected
        }
        let outside = Set(results.filter(\.2).map(\.0))
        let now = Date()
        let cutoff = now.addingTimeInterval(-Double(settings.retentionHours) * 3600)
        for (id, latency, isOutside) in results where !isOutside {
            var samples = probes[id, default: []]
            samples.append(ProbeSample(time: now, latencyMs: latency))
            if let first = samples.first, first.time < cutoff { samples.removeAll { $0.time < cutoff } }
            probes[id] = samples
        }
        for id in outside { probes[id] = nil }
        hostOutsideTunnel = outside
        lastProbeAt = now
    }
}
