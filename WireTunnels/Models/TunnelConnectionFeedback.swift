import Foundation

enum TunnelConnectionStatus: Equatable {
    case idle, connected, connecting, reconnecting, connectionLost, statusUnavailable

    var systemImage: String {
        switch self {
        case .idle: return "network.slash"
        case .connected: return "network"
        case .connecting, .reconnecting: return "arrow.triangle.2.circlepath"
        case .connectionLost: return "exclamationmark.circle"
        case .statusUnavailable: return "questionmark.circle"
        }
    }

    var description: String {
        switch self {
        case .idle: return "No tunnels connected"
        case .connected: return "Connected"
        case .connecting: return "Connecting..."
        case .reconnecting: return "Reconnecting..."
        case .connectionLost: return "Connection lost"
        case .statusUnavailable: return "Status unavailable"
        }
    }

    func menuBarImage(hasWarnings: Bool, hasError: Bool) -> String {
        if hasError { return "exclamationmark.octagon" }
        switch self {
        case .connecting, .reconnecting, .connectionLost, .statusUnavailable: return systemImage
        case .idle, .connected:
            return hasWarnings ? "exclamationmark.triangle" : systemImage
        }
    }
}

/// Keeps background connection feedback separate from alerts for user actions.
struct TunnelConnectionFeedback {
    private var activity: [UUID: TunnelConnectionStatus] = [:]
    private(set) var issues: [UUID: String] = [:]
    /// Awake time (system uptime) at which the first of the failed status checks in a row began.
    private(set) var statusFailingSince: TimeInterval?
    private(set) var statusUnavailable = false

    /// How long the status must stay unreadable before "Connected" can no longer be claimed.
    static let statusUnavailableAfter: TimeInterval = 60

    mutating func begin(_ id: UUID, reconnecting: Bool) {
        activity[id] = reconnecting ? .reconnecting : .connecting
    }

    mutating func finish(_ id: UUID) {
        activity.removeValue(forKey: id)
    }

    mutating func connected(_ id: UUID) {
        issues.removeValue(forKey: id)
    }

    mutating func completeConnection(_ id: UUID, isActive: Bool) {
        if isActive { connected(id) }
        else { lost(id) }
    }

    mutating func disconnected(_ id: UUID) {
        issues.removeValue(forKey: id)
    }

    mutating func lost(_ id: UUID) {
        issues[id] = "Connection lost"
    }

    /// A tunnel is missing from the status. True when nobody asked for that: it was up and idle
    /// before the status was requested, and no operation has started on it since.
    mutating func vanished(_ id: UUID, wasSettled: Bool, isBusy: Bool) -> Bool {
        guard !isBusy else { return false }
        lost(id)
        return wasSettled
    }

    /// The caller logs every failure, but only user actions produce an alert.
    @discardableResult
    mutating func failed(_ id: UUID, message: String, automatic: Bool) -> String? {
        issues[id] = message
        return automatic ? nil : message
    }

    /// True once per outage, when it has lasted long enough to tell the user.
    mutating func statusCheckFailed(startedAt: TimeInterval, now: TimeInterval) -> Bool {
        let since = statusFailingSince ?? startedAt
        statusFailingSince = since
        guard !statusUnavailable, now - since >= Self.statusUnavailableAfter else { return false }
        statusUnavailable = true
        return true
    }

    mutating func clearStatusFailure() {
        statusFailingSince = nil
        statusUnavailable = false
    }

    func status(for id: UUID, isActive: Bool) -> TunnelConnectionStatus? {
        if let status = activity[id] { return status }
        if issues[id] != nil { return .connectionLost }
        return statusUnavailable && isActive ? .statusUnavailable : nil
    }

    func menuBarStatus(hasActiveTunnels: Bool) -> TunnelConnectionStatus {
        if activity.values.contains(.reconnecting) { return .reconnecting }
        if !activity.isEmpty { return .connecting }
        if !issues.isEmpty { return .connectionLost }
        guard hasActiveTunnels else { return .idle }
        return statusUnavailable ? .statusUnavailable : .connected
    }

    mutating func retain(tunnelIDs: Set<UUID>) {
        activity = activity.filter { tunnelIDs.contains($0.key) }
        issues = issues.filter { tunnelIDs.contains($0.key) }
    }
}
