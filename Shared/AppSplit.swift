import Foundation

/// App-based split tunnel: only the chosen apps send their traffic through the tunnel, every
/// other app uses the normal network. Shared by the app and the helper, which checks the route
/// request again before it runs `route` as root.
nonisolated enum AppSplit {
    /// The destinations of the one scoped default route a tunnel in this mode gets, one per family.
    static let defaultDestinations = ["0.0.0.0/0", "::/0"]

    /// wg-quick config for a tunnel that must not take the Mac's traffic: `Table = off` so it
    /// installs no routes, and no `DNS` (that would move every app's lookups into the tunnel).
    /// A config without an `[Interface]` section is returned unchanged; wg-quick rejects it anyway.
    static func rewrite(_ config: String) -> String {
        var inInterface = false
        var lines: [String] = []
        for line in config.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") {
                inInterface = trimmed.caseInsensitiveCompare("[Interface]") == .orderedSame
                lines.append(line)
                if inInterface { lines.append("Table = off") }
                continue
            }
            if inInterface {
                let key = trimmed.split(separator: "=", maxSplits: 1).first?
                    .trimmingCharacters(in: .whitespaces) ?? ""
                if key.caseInsensitiveCompare("DNS") == .orderedSame
                    || key.caseInsensitiveCompare("Table") == .orderedSame { continue }
            }
            lines.append(line)
        }
        return lines.joined(separator: "\n")
    }

    static func isScopedDefault(cidr: String) -> Bool { defaultDestinations.contains(cidr) }

    /// `route` arguments (after `add` or `delete`) for the default route that only a socket
    /// bound to `interface` uses; the system's own default route is not touched.
    static func scopedRouteArguments(cidr: String, interface: String) -> [String] {
        [cidr.contains(":") ? "-inet6" : "-inet", "default", "-ifscope", interface, "-interface", interface]
    }

    /// Host routes to the tunnel's DNS servers. Split DNS queries come from the system resolver,
    /// not from a chosen app, so it needs a system route. Only servers the tunnel carries.
    static func dnsRouteCIDRs(servers: [String], allowedIPs: [String]) -> [String] {
        servers.filter { server in allowedIPs.contains { contains(cidr: $0.trimmingCharacters(in: .whitespaces), host: server) } }
            .map { $0 + ($0.contains(":") ? "/128" : "/32") }
    }

    /// `route delete` output meaning there is nothing left to remove. An interface route dies with
    /// its interface, and naming that vanished interface is then an error of its own: "bad interface
    /// name" for a scoped route, "bad address" for a host or network route.
    static func isRouteAlreadyGone(output: String, onInterface: Bool) -> Bool {
        output.contains("not in table") || (onInterface && (output.contains("bad interface name") || output.contains("bad address")))
    }

    /// One tunnel's share of an app's traffic: flows to `ranges` (the tunnel's AllowedIPs) leave
    /// through `interface`; an empty interface means the tunnel is down and those flows are blocked.
    struct Rule: Equatable {
        var interface: String
        var ranges: [String]

        var plist: [String: Any] { ["interface": interface, "ranges": ranges] }

        init(interface: String, ranges: [String]) {
            self.interface = interface
            self.ranges = ranges
        }

        init?(plist: [String: Any]) {
            guard let interface = plist["interface"] as? String, let ranges = plist["ranges"] as? [String] else { return nil }
            self.init(interface: interface, ranges: ranges)
        }
    }

    /// What the proxy extension is told: for each chosen app, one rule per tunnel it is chosen in.
    /// An app's traffic outside every rule's ranges is left to the normal network.
    static func proxyRules(_ tunnels: [(apps: [String], interface: String?, ranges: [String])]) -> [String: [Rule]] {
        var rules: [String: [Rule]] = [:]
        for tunnel in tunnels {
            let ranges = tunnel.ranges.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            for app in tunnel.apps where isValidAppID(app) {
                rules[app, default: []].append(Rule(interface: tunnel.interface ?? "", ranges: ranges))
            }
        }
        return rules
    }

    /// The first rule whose ranges contain `host`. A host that is not an IP literal matches nothing.
    /// Rules for a flow's signing id: the chosen app itself or its helper processes
    /// (Electron and Chromium apps network from `<app id>.helper...`).
    static func rules(forApp id: String, in apps: [String: [Rule]]) -> [Rule]? {
        if let exact = apps[id] { return exact }
        return apps.first { id.hasPrefix($0.key + ".") }?.value
    }

    static func rule(for host: String, in rules: [Rule]) -> Rule? {
        rules.first { rule in rule.ranges.contains { contains(cidr: $0, host: host) } }
    }

    /// Whether the IPv4 or IPv6 literal `host` is inside `cidr` (a bare address counts as a host route).
    static func contains(cidr: String, host: String) -> Bool {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count <= 2, var network = bytes(parts[0]), var address = bytes(String(host.split(separator: "%").first ?? "")) else {
            return false
        }
        // An IPv4 address seen as ::ffff:a.b.c.d is that IPv4 address.
        let mapped: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
        if address.count == 16, network.count == 4, Array(address[0..<12]) == mapped { address = Array(address[12...]) }
        if network.count == 16, address.count == 4, Array(network[0..<12]) == mapped { network = Array(network[12...]) }
        guard network.count == address.count else { return false }
        let prefix: Int
        if parts.count == 2 {
            guard let value = Int(parts[1]), (0...network.count * 8).contains(value) else { return false }
            prefix = value
        } else {
            prefix = network.count * 8
        }
        for bit in 0..<prefix {
            let mask = UInt8(0x80 >> (bit % 8))
            if network[bit / 8] & mask != address[bit / 8] & mask { return false }
        }
        return true
    }

    private static func bytes(_ literal: String) -> [UInt8]? {
        var v4 = in_addr()
        if inet_pton(AF_INET, literal, &v4) == 1 { return withUnsafeBytes(of: &v4) { Array($0) } }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, literal, &v6) == 1 { return withUnsafeBytes(of: &v6) { Array($0) } }
        return nil
    }

    /// An app's signing identifier, as the system extension sees it in a flow's metadata.
    static func isValidAppID(_ value: String) -> Bool {
        value.range(of: "^[A-Za-z0-9._-]{1,255}$", options: .regularExpression) != nil
    }
}
