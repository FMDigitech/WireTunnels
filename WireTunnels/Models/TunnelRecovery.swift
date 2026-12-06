import Foundation

/// Decides when a connected tunnel has stopped answering and should be restarted. It uses only
/// what WireGuard itself reports (handshake time and byte counters): no host is probed.
nonisolated struct TunnelRecovery {
    struct Reading {
        let id: UUID
        let isActive: Bool
        let connectedAt: Date?
        let lastHandshake: Date?
        let rx: Int64
        let tx: Int64
    }

    enum Action: Equatable {
        case none
        case restart(attempt: Int)
        case giveUp
    }

    /// WireGuard drops a session after this long without a new handshake.
    static let staleHandshake: TimeInterval = 180
    /// How long bytes must go out with nothing coming back.
    static let silence: TimeInterval = 60
    /// How long each attempt is given before the next one. Their number is the number of attempts.
    static let waits: [TimeInterval] = [120, 300, 900]

    private struct Track {
        var rx: Int64
        /// When `rx` last moved, and what had been sent by then.
        var rxSince: Date
        var txThen: Int64
        var attempts = 0
        var notBefore: Date?
        var gaveUp = false
    }

    private var tracks: [UUID: Track] = [:]

    mutating func observe(_ reading: Reading, online: Bool, now: Date) -> Action {
        guard reading.isActive else {
            tracks[reading.id] = nil
            return .none
        }
        var track = tracks[reading.id] ?? Track(rx: reading.rx, rxSince: now, txThen: reading.tx)
        defer { tracks[reading.id] = track }
        let moved = reading.rx != track.rx
        if moved || !online {
            track.rx = reading.rx
            track.rxSince = now
            track.txThen = reading.tx
        }
        guard online else { return .none }

        let age = reading.lastHandshake.map { now.timeIntervalSince($0) }
        if let age, age < Self.staleHandshake, reading.rx > 0 {
            track.attempts = 0
            track.notBefore = nil
            track.gaveUp = false
            return .none
        }
        let neverAnswered = HandshakeHealth.isUnanswered(
            isActive: true, connectedAt: reading.connectedAt, lastHandshake: reading.lastHandshake,
            rxBytes: reading.rx, txBytes: reading.tx, now: now)
        let wentSilent = (age ?? 0) >= Self.staleHandshake
            && now.timeIntervalSince(track.rxSince) >= Self.silence && reading.tx > track.txThen
        guard neverAnswered || wentSilent, !track.gaveUp, now >= (track.notBefore ?? .distantPast) else { return .none }
        guard track.attempts < Self.waits.count else {
            track.gaveUp = true
            return .giveUp
        }
        track.notBefore = now.addingTimeInterval(Self.waits[track.attempts])
        track.attempts += 1
        return .restart(attempt: track.attempts)
    }
}
