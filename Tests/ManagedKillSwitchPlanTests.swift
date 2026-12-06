import Foundation

@main
struct ManagedKillSwitchPlanTests {
    static func check(_ condition: Bool, _ message: String) {
        guard condition else { print("FAIL: \(message)"); exit(1) }
    }

    static func main() {
        typealias Tunnel = ManagedKillSwitchPlan.Tunnel
        let shared = UUID(), personal = UUID(), other = UUID()

        // The administrator switched the kill switch on while this account was already connected.
        let turnedOn = ManagedKillSwitchPlan.actions(
            for: [Tunnel(id: shared, isManaged: true, isActive: true, wantsKillSwitch: true)], armed: [])
        check(turnedOn.arm == [shared] && turnedOn.disarm.isEmpty, "a connected shared tunnel with a new policy is armed")

        // Already armed: nothing to do, so a poll does not rebuild the rules every time.
        let already = ManagedKillSwitchPlan.actions(
            for: [Tunnel(id: shared, isManaged: true, isActive: true, wantsKillSwitch: true)], armed: [shared])
        check(already.isEmpty, "an armed tunnel is left alone")

        // Switched off: the rules are released, even if the tunnel is down, so a block is not left behind.
        let turnedOff = ManagedKillSwitchPlan.actions(
            for: [Tunnel(id: shared, isManaged: true, isActive: false, wantsKillSwitch: false)], armed: [shared])
        check(turnedOff.disarm == [shared] && turnedOff.arm.isEmpty, "a tunnel that is no longer wanted is released")

        // Not connected: the rules are armed when it connects, not before.
        let idle = ManagedKillSwitchPlan.actions(
            for: [Tunnel(id: shared, isManaged: true, isActive: false, wantsKillSwitch: true)], armed: [])
        check(idle.isEmpty, "a disconnected tunnel is not armed")

        // A personal tunnel belongs to its user: never armed or released from the shared policy.
        let own = ManagedKillSwitchPlan.actions(
            for: [Tunnel(id: personal, isManaged: false, isActive: true, wantsKillSwitch: true),
                  Tunnel(id: other, isManaged: false, isActive: true, wantsKillSwitch: false)], armed: [other])
        check(own.isEmpty, "personal tunnels are not touched")

        // Several tunnels at once keep their order.
        let a = UUID(), b = UUID(), c = UUID()
        let many = ManagedKillSwitchPlan.actions(
            for: [Tunnel(id: a, isManaged: true, isActive: true, wantsKillSwitch: true),
                  Tunnel(id: b, isManaged: true, isActive: true, wantsKillSwitch: false),
                  Tunnel(id: c, isManaged: true, isActive: true, wantsKillSwitch: true)], armed: [b])
        check(many.arm == [a, c] && many.disarm == [b], "arm and release in one pass")
        print("PASS: a shared tunnel's kill switch follows the administrator's policy")
    }
}
