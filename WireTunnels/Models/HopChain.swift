import Foundation

/// Pairs two personal tunnels into a client-side multi-hop chain: `hopTunnelID`
/// connects normally, then `exitTunnelID`'s WireGuard handshake/data packets are
/// routed through the hop's interface via a host route (see
/// `TunnelManager.connectHopChain`), so the exit server sees traffic arriving from
/// the hop's exit IP rather than the real one.
struct HopChain: Identifiable, Codable, Equatable {
    let id: UUID
    var hopTunnelID: UUID
    var exitTunnelID: UUID
    var isEnabled: Bool
    var createdAt: Date

    init(hopTunnelID: UUID, exitTunnelID: UUID, isEnabled: Bool = true) {
        self.id = UUID()
        self.hopTunnelID = hopTunnelID
        self.exitTunnelID = exitTunnelID
        self.isEnabled = isEnabled
        self.createdAt = Date()
    }
}

extension HopChain {
    /// The chains that are up as a whole: enabled, with both legs active.
    static func running(_ chains: [HopChain], active: Set<UUID>) -> [HopChain] {
        chains.filter { $0.isEnabled && active.contains($0.hopTunnelID) && active.contains($0.exitTunnelID) }
    }

    /// Of the chains that were running, those whose exit is now up without its hop. Left like
    /// that, the exit would talk to its server straight over the network, from your own address.
    static func orphaned(_ wasRunning: [HopChain], active: Set<UUID>) -> [HopChain] {
        wasRunning.filter { !active.contains($0.hopTunnelID) && active.contains($0.exitTunnelID) }
    }

    /// The order of a restart: the running chains' hops, then everything else, so that an exit
    /// comes back only once its hop has.
    static func restartPhases(_ ids: [UUID], running: [HopChain]) -> (first: [UUID], then: [UUID]) {
        let hops = Set(running.map(\.hopTunnelID))
        return (ids.filter { hops.contains($0) }, ids.filter { !hops.contains($0) })
    }

    /// The hop's own server must stay on the physical network. An exit whose AllowedIPs cover it
    /// would send the hop's packets back into itself, a loop that passes nothing. A hop that
    /// routes everything already has that route from wg-quick.
    static func needsHopServerRoute(hopServer: String, hopAllowedIPs: [String], exitAllowedIPs: [String]) -> Bool {
        guard let family = IPFamilyRouting.family(of: hopServer) else { return false }
        return !IPFamilyRouting.routesAll(family, allowedIPs: hopAllowedIPs)
            && IPFamilyRouting.covers(hopServer, allowedIPs: exitAllowedIPs)
    }

    static func hostCIDR(_ address: String) -> String { address + (address.contains(":") ? "/128" : "/32") }
}
