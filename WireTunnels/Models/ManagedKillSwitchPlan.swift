import Foundation

/// Keeps the kill switch of a shared tunnel in step with the policy an administrator set.
///
/// The policy is reloaded from the shared store every few polls, and an administrator can switch the
/// kill switch on from another account while this account is already connected. Without this step the
/// switch and the Network Doctor would show it as on while no firewall rule was loaded, until the next
/// reconnect or relaunch.
nonisolated enum ManagedKillSwitchPlan {
    struct Tunnel: Equatable {
        let id: UUID
        let isManaged: Bool
        let isActive: Bool
        /// The administrator's policy: `Tunnel.isKillSwitchEnabled`.
        let wantsKillSwitch: Bool
    }

    struct Actions: Equatable {
        var arm: [UUID] = []
        var disarm: [UUID] = []
        var isEmpty: Bool { arm.isEmpty && disarm.isEmpty }
    }

    /// Arms a connected shared tunnel that should be protected and is not, and releases one that is armed
    /// but no longer wanted (also when it is not connected, so a block left behind does not stay).
    /// Personal tunnels are never touched: their kill switch belongs to each user.
    static func actions(for tunnels: [Tunnel], armed: Set<UUID>) -> Actions {
        var result = Actions()
        for tunnel in tunnels where tunnel.isManaged {
            let isArmed = armed.contains(tunnel.id)
            if tunnel.wantsKillSwitch, tunnel.isActive, !isArmed {
                result.arm.append(tunnel.id)
            } else if !tunnel.wantsKillSwitch, isArmed {
                result.disarm.append(tunnel.id)
            }
        }
        return result
    }
}
