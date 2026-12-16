import Foundation

/// Good / Fair / Poor verdict shown next to a tunnel. `unmeasured` is not "bad": it means no
/// probe has produced a value yet (monitoring off, tunnel down, or the window is still filling).
nonisolated enum QualityLevel: String, Equatable {
    case good = "Good"
    case fair = "Fair"
    case poor = "Poor"
    case unmeasured = "Not measured"
}

/// The limits that turn a latency and a loss figure into a verdict. The defaults are a starting
/// point the user can change in Settings › Monitoring, not a standard.
nonisolated struct QualityThresholds: Codable, Equatable {
    var fairPingMs: Double = 60
    var poorPingMs: Double = 150
    var fairLossPercent: Double = 1
    var poorLossPercent: Double = 3

    static let standard = QualityThresholds()

    /// Fair limits must sit below poor limits, and nothing may be negative.
    var isValid: Bool {
        fairPingMs > 0 && fairLossPercent >= 0
            && fairPingMs < poorPingMs && fairLossPercent < poorLossPercent
    }

    func level(for stats: LinkQualityStats) -> QualityLevel {
        guard let median = stats.medianMs else { return stats.sent > 0 ? .poor : .unmeasured }
        if median >= poorPingMs || stats.lossPercent >= poorLossPercent { return .poor }
        if median >= fairPingMs || stats.lossPercent >= fairLossPercent { return .fair }
        return .good
    }
}

/// One probe: `latencyMs == nil` means the probe got no reply.
nonisolated struct ProbeSample: Equatable {
    let time: Date
    let latencyMs: Double?
}

/// Latency and loss over a window of probes. "95% under" is the p95: not a maximum.
nonisolated struct LinkQualityStats: Equatable {
    let sent: Int
    let lost: Int
    let medianMs: Double?
    let p95Ms: Double?

    var lossPercent: Double { sent == 0 ? 0 : Double(lost) / Double(sent) * 100 }

    /// Every recent probe was lost, yet WireGuard completed a handshake in the last 3 minutes (it renews every
    /// 2 while traffic flows): the tunnel works and the host simply does not answer pings, often a firewall.
    func hostIsSilent(lastHandshake: Date?, now: Date = Date()) -> Bool {
        guard sent >= 3, lost == sent, let lastHandshake else { return false }
        return now.timeIntervalSince(lastHandshake) < 180
    }
    var isMeasured: Bool { sent > 0 }

    init(samples: [ProbeSample]) {
        sent = samples.count
        lost = samples.filter { $0.latencyMs == nil }.count
        let values = samples.compactMap(\.latencyMs).sorted()
        medianMs = Self.percentile(values, 0.5)
        p95Ms = Self.percentile(values, 0.95)
    }

    /// Nearest-rank percentile; nil for an empty list.
    private static func percentile(_ sorted: [Double], _ p: Double) -> Double? {
        guard !sorted.isEmpty else { return nil }
        let rank = Int((p * Double(sorted.count)).rounded(.up))
        return sorted[min(max(rank - 1, 0), sorted.count - 1)]
    }
}

/// A traffic rate for people: Mbps from 1 Mbps up, kbps below, so a quiet tunnel reads "350 kbps"
/// and never "0.0 Mbps". Only an exact zero reads zero.
nonisolated enum RateFormat {
    static func text(mbps value: Double) -> String {
        if value >= 100 { return String(format: "%.0f Mbps", value) }
        if value >= 1 { return String(format: "%.1f Mbps", value) }
        let kbps = value * 1_000
        if kbps >= 100 { return String(format: "%.0f kbps", kbps) }
        if kbps >= 1 { return String(format: "%.1f kbps", kbps) }
        return value > 0 ? "<1 kbps" : "0 kbps"
    }
}

/// How often and for how long the optional active probes run.
nonisolated struct ProbePlan: Equatable {
    static let intervals: [Int] = [5, 10, 30, 60]
    static let retentionHours: [Int] = [1, 6, 24]
    /// Rough wire cost used for the Settings preview; stated there as approximate.
    static let bytesPerProbe = 300
    static let bytesPerStoredSample = 120

    var intervalSeconds: Int
    var retentionHours: Int

    var probesPerDay: Int { 86_400 / max(intervalSeconds, 1) }
    var samplesKept: Int { retentionHours * 3_600 / max(intervalSeconds, 1) }
    var trafficPerDayBytes: Int { probesPerDay * Self.bytesPerProbe }
    var memoryBytesPerTunnel: Int { samplesKept * Self.bytesPerStoredSample }
}

/// What the user chose in Settings › Monitoring. Probes are opt-in: nothing is sent until `enabled`.
nonisolated struct MonitoringSettings: Codable, Equatable {
    var enabled = false
    /// Empty = ping each tunnel's own server (outside the tunnel); otherwise a host probed through the tunnel.
    var destination = ""
    var intervalSeconds = 10
    var retentionHours = 6
    var thresholds = QualityThresholds.standard
    /// Per-tunnel host, keyed by tunnel id; overrides `destination` for that tunnel and is probed through it.
    var tunnelDestinations: [String: String] = [:]

    var plan: ProbePlan { ProbePlan(intervalSeconds: intervalSeconds, retentionHours: retentionHours) }

    /// Why the settings cannot be applied yet, shown next to the field. nil = valid.
    var validationMessage: String? {
        if !ProbePlan.intervals.contains(intervalSeconds) { return "Pick one of the listed intervals." }
        if !thresholds.isValid { return "Fair limits must be lower than Poor limits." }
        for host in [destination] + Array(tunnelDestinations.values) {
            let host = host.trimmingCharacters(in: .whitespaces)
            if !host.isEmpty, host.rangeOfCharacter(from: CharacterSet(charactersIn: " /\\\"'`;&|<>$")) != nil {
                return "Use a host name or an IP address, nothing else."
            }
        }
        return nil
    }

    /// The host probed for this tunnel: its own override, else the global one. Empty = its server, outside the tunnel.
    func destination(for tunnelID: UUID) -> String {
        let own = tunnelDestinations[tunnelID.uuidString]?.trimmingCharacters(in: .whitespaces) ?? ""
        return own.isEmpty ? destination.trimmingCharacters(in: .whitespaces) : own
    }

    /// True when every address a host resolved to is an IP none of the tunnel's AllowedIPs carry:
    /// WireGuard would drop every probe. Not an IP (or nothing resolved) = not judged, probed as usual.
    static func isOutside(_ addresses: [String], allowedIPs: [String]) -> Bool {
        let carried = allowedIPs.compactMap(subnet)
        return !addresses.isEmpty && addresses.allSatisfy { address in
            subnet(address) != nil && !carried.contains { $0.contains(address) }
        }
    }

    /// A likely host inside the tunnel to ping: the first address of the tunnel's own network
    /// (the usual server address, e.g. 10.8.0.1 for a client at 10.8.0.25). IPv4 only; nil when there is no guess.
    static func suggestedHost(tunnelAddresses: [String], allowedIPs: [String]) -> String? {
        for entry in tunnelAddresses {
            let own = entry.split(separator: "/").first.map(String.init) ?? entry
            guard !own.contains(":") else { continue }
            let networks = (allowedIPs + [entry]).compactMap(subnet).compactMap { net -> (String, Int)? in
                let parts = net.canonicalCIDR.split(separator: "/")
                guard parts.count == 2, let prefix = Int(parts[1]), (16...30).contains(prefix),
                      !parts[0].contains(":"), net.contains(own) else { return nil }
                return (String(parts[0]), prefix)
            }
            // The narrowest network around the tunnel's address is its own; 10.0.0.0/8-style routes are too broad to guess from.
            guard let network = networks.max(by: { $0.1 < $1.1 })?.0 else { continue }
            var octets = network.split(separator: ".").compactMap { Int($0) }
            guard octets.count == 4 else { continue }
            octets[3] += 1
            let guess = octets.map(String.init).joined(separator: ".")
            if guess != own { return guess }
        }
        return nil
    }

    private static func subnet(_ text: String) -> IPSubnet? {
        let text = text.trimmingCharacters(in: .whitespaces)
        return IPSubnet(text.contains("/") ? text : text + (text.contains(":") ? "/128" : "/32"))
    }
}

nonisolated extension MonitoringSettings {
    // Settings saved before 1.2.1 have no tunnelDestinations; decode them instead of resetting to defaults.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = MonitoringSettings()
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? d.enabled
        destination = try c.decodeIfPresent(String.self, forKey: .destination) ?? d.destination
        intervalSeconds = try c.decodeIfPresent(Int.self, forKey: .intervalSeconds) ?? d.intervalSeconds
        retentionHours = try c.decodeIfPresent(Int.self, forKey: .retentionHours) ?? d.retentionHours
        thresholds = try c.decodeIfPresent(QualityThresholds.self, forKey: .thresholds) ?? d.thresholds
        tunnelDestinations = try c.decodeIfPresent([String: String].self, forKey: .tunnelDestinations) ?? [:]
    }
}
