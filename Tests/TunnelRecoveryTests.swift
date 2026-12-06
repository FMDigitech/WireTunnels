import Foundation

@main
struct TunnelRecoveryTests {
    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            print("FAIL: \(message)")
            exit(1)
        }
    }

    static let id = UUID()
    static let start = Date(timeIntervalSince1970: 1_000_000)

    static func reading(handshakeAt: TimeInterval?, rx: Int64, tx: Int64, active: Bool = true) -> TunnelRecovery.Reading {
        TunnelRecovery.Reading(id: id, isActive: active, connectedAt: start,
                               lastHandshake: handshakeAt.map { start.addingTimeInterval($0) }, rx: rx, tx: tx)
    }

    static func at(_ seconds: TimeInterval) -> Date { start.addingTimeInterval(seconds) }

    static func main() {
        // A healthy tunnel: recent handshake, whatever the counters do.
        var recovery = TunnelRecovery()
        expect(recovery.observe(reading(handshakeAt: 5, rx: 100, tx: 100), online: true, now: at(10)) == .none, "healthy")
        // Idle for a long time: an old handshake alone is normal, nothing was sent.
        expect(recovery.observe(reading(handshakeAt: 5, rx: 100, tx: 100), online: true, now: at(900)) == .none,
               "an idle tunnel is not restarted")

        // It stops answering: sending, nothing back, handshake older than three minutes.
        expect(recovery.observe(reading(handshakeAt: 5, rx: 100, tx: 400), online: true, now: at(930)) == .restart(attempt: 1),
               "first restart as soon as the silence is clear")
        expect(recovery.observe(reading(handshakeAt: nil, rx: 0, tx: 148), online: true, now: at(960)) == .none,
               "wait after a restart")
        expect(recovery.observe(reading(handshakeAt: nil, rx: 0, tx: 900), online: true, now: at(1060)) == .restart(attempt: 2),
               "second attempt after two minutes")
        expect(recovery.observe(reading(handshakeAt: nil, rx: 0, tx: 1500), online: true, now: at(1200)) == .none, "five minutes")
        expect(recovery.observe(reading(handshakeAt: nil, rx: 0, tx: 2500), online: true, now: at(1370)) == .restart(attempt: 3),
               "third attempt")
        expect(recovery.observe(reading(handshakeAt: nil, rx: 0, tx: 3500), online: true, now: at(1500)) == .none, "fifteen minutes")
        expect(recovery.observe(reading(handshakeAt: nil, rx: 0, tx: 9000), online: true, now: at(2300)) == .giveUp, "give up")
        expect(recovery.observe(reading(handshakeAt: nil, rx: 0, tx: 9900), online: true, now: at(9000)) == .none,
               "only said once")
        // It comes back: the count starts again.
        expect(recovery.observe(reading(handshakeAt: 9010, rx: 500, tx: 10_000), online: true, now: at(9015)) == .none, "back")
        expect(recovery.observe(reading(handshakeAt: 9010, rx: 500, tx: 12_000), online: true, now: at(9300)) == .restart(attempt: 1),
               "a later silence is attempt 1 again")

        // Never answered since it connected.
        var fresh = TunnelRecovery()
        expect(fresh.observe(reading(handshakeAt: nil, rx: 0, tx: 148), online: true, now: at(10)) == .none, "grace period")
        expect(fresh.observe(reading(handshakeAt: nil, rx: 0, tx: 600), online: true, now: at(30)) == .restart(attempt: 1),
               "no answer at all")

        // Without a network there is nothing to blame the tunnel for.
        var offline = TunnelRecovery()
        _ = offline.observe(reading(handshakeAt: 5, rx: 100, tx: 100), online: true, now: at(10))
        expect(offline.observe(reading(handshakeAt: 5, rx: 100, tx: 900), online: false, now: at(900)) == .none, "offline")
        expect(offline.observe(reading(handshakeAt: 5, rx: 100, tx: 950), online: true, now: at(910)) == .none,
               "the silence is counted again from when the network is back")
        expect(offline.observe(reading(handshakeAt: 5, rx: 100, tx: 2000), online: true, now: at(980)) == .restart(attempt: 1),
               "still silent a minute later")

        // A disconnected tunnel is forgotten.
        var forgotten = TunnelRecovery()
        _ = forgotten.observe(reading(handshakeAt: nil, rx: 0, tx: 600), online: true, now: at(30))
        _ = forgotten.observe(reading(handshakeAt: nil, rx: 0, tx: 0, active: false), online: true, now: at(40))
        expect(forgotten.observe(reading(handshakeAt: nil, rx: 0, tx: 600), online: true, now: at(50)) == .restart(attempt: 1),
               "state dropped on disconnect")
        print("PASS: silent tunnels are restarted with growing waits, idle and offline ones are left alone")
    }
}
