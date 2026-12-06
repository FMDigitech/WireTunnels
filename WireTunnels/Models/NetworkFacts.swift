import Foundation

/// What the Mac's network looks like right now: the physical link, its router and DNS, and the
/// VPN interfaces. Pure, so changes between two readings can be tested.
nonisolated struct NetworkFacts: Equatable, Sendable {
    enum Link: String, Sendable {
        case wifi, ethernet, none
    }

    struct VPN: Equatable, Hashable, Sendable {
        let interface: String
        let address: String
    }

    var link: Link
    var interface: String?
    /// nil without Location permission, even on Wi-Fi.
    var wifiName: String?
    var address: String?
    var router: String?
    var dnsServers: [String]
    var vpns: [VPN]
    /// Interfaces of this app's connected tunnels.
    var ownInterfaces: Set<String>

    var externalVPNs: [VPN] { vpns.filter { !ownInterfaces.contains($0.interface) } }

    var networkName: String {
        switch link {
        case .wifi: return wifiName.map { "Wi-Fi “\($0)”" } ?? "Wi-Fi"
        case .ethernet: return "Ethernet"
        case .none: return "No network"
        }
    }

    /// VPN interfaces with an address that can be routed. macOS keeps several utun interfaces of
    /// its own (Continuity, device pairing) with link-local or unique-local IPv6 only.
    // shortcut: a VPN that carries only unique-local IPv6 (fc00::/7) is not seen.
    static func vpns(in interfaces: [String: [String]]) -> [VPN] {
        interfaces.compactMap { name, addresses -> VPN? in
            guard ["utun", "ipsec", "ppp", "tun", "tap"].contains(where: { name.hasPrefix($0) }) else { return nil }
            let routable = addresses.sorted().first { address in
                if address.contains(":") { return address.hasPrefix("2") || address.hasPrefix("3") }
                return !address.hasPrefix("169.254.") && !address.hasPrefix("127.")
            }
            return routable.map { VPN(interface: name, address: $0) }
        }.sorted { $0.interface < $1.interface }
    }

    static func events(from old: NetworkFacts, to new: NetworkFacts, at time: Date) -> [NetworkEvent] {
        var events: [NetworkEvent] = []
        func add(_ kind: NetworkEvent.Kind, _ title: String, _ detail: String) {
            events.append(NetworkEvent(time: time, kind: kind, title: title, detail: detail))
        }
        let place = [new.interface, new.address.map { "address \($0)" }, new.router.map { "router \($0)" }]
            .compactMap { $0 }.joined(separator: " · ")
        if (old.link, old.interface) != (new.link, new.interface) || (old.wifiName, old.router) != (new.wifiName, new.router) {
            add(.network, new.link == .none ? "Network lost" : "Connected to \(new.networkName)", place)
        } else if old.address != new.address {
            add(.network, "New IP address", place)
        }
        if old.dnsServers != new.dnsServers, new.link != .none {
            let list = { (servers: [String]) in servers.isEmpty ? "none" : servers.joined(separator: ", ") }
            add(.dns, "DNS servers changed", "\(list(old.dnsServers)) → \(list(new.dnsServers))")
        }
        // An interface that was ever ours on either side is never reported as someone else's VPN.
        let ours = old.ownInterfaces.union(new.ownInterfaces)
        let before = Set(old.vpns.map(\.interface)), after = Set(new.vpns.map(\.interface))
        for vpn in new.vpns where !before.contains(vpn.interface) && !ours.contains(vpn.interface) {
            add(.vpnUp, "Another VPN connected", "\(vpn.interface) · \(vpn.address)")
        }
        for vpn in old.vpns where !after.contains(vpn.interface) && !ours.contains(vpn.interface) {
            add(.vpnDown, "A VPN outside WireTunnels disconnected", "\(vpn.interface) · \(vpn.address)")
        }
        return events
    }
}

/// One line of the network history. Kept on this Mac only.
nonisolated struct NetworkEvent: Codable, Equatable, Identifiable, Sendable {
    enum Kind: String, Codable, Sendable {
        case tunnelUp, tunnelDown, tunnelProblem, network, dns, vpnUp, vpnDown, recovery
    }

    static let limit = 500

    var id = UUID()
    let time: Date
    let kind: Kind
    let title: String
    let detail: String

    /// `new` in the order they happened, in front of the older history, without passing `limit`.
    static func adding(_ new: [NetworkEvent], to history: [NetworkEvent]) -> [NetworkEvent] {
        Array((new.reversed() + history).prefix(limit))
    }
}
