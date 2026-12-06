import Darwin
import Foundation

/// One line of a check: what was looked at, what was found and what to do about it.
nonisolated struct CheckStep: Identifiable, Equatable, Sendable {
    enum State: Int, Sendable {
        case ok, skipped, warning, failed
    }

    let id: String
    let title: String
    let state: State
    let detail: String
    var advice: String? = nil

    static func worst(_ steps: [CheckStep]) -> State {
        steps.map(\.state).max { $0.rawValue < $1.rawValue } ?? .skipped
    }
}

/// "Why is the network not working?", from the cable outwards. Pure: the measurements are passed in.
nonisolated enum ConnectivityCheckup {
    /// What Apple's captive-portal page answered.
    enum Web: Equatable, Sendable {
        case open
        case portal
        case unreachable(String)
    }

    struct Input: Sendable {
        /// "Wi-Fi “Home”", "Ethernet".
        let network: String
        let address: String?
        let router: String?
        /// nil when there is no router to ping.
        let routerReplies: Bool?
        let resolves: Bool
        let web: Web
        /// The tunnel that carries all traffic, if one does.
        let tunnelCarryingAll: String?
    }

    static func steps(_ input: Input) -> [CheckStep] {
        let linked = input.address.map { !$0.hasPrefix("169.254.") } ?? false
        var steps: [CheckStep] = []
        if linked {
            steps.append(CheckStep(id: "link", title: "Network", state: .ok,
                                   detail: "\(input.network), address \(input.address ?? "")"))
        } else {
            steps.append(CheckStep(
                id: "link", title: "Network", state: .failed,
                detail: input.address == nil ? "No Wi-Fi or Ethernet connection with an address."
                    : "The address \(input.address ?? "") was made up by this Mac: the network did not give one.",
                advice: "Check the cable or join a Wi-Fi network; restarting the router often fixes a missing address."))
            for (id, title) in [("router", "Router"), ("dns", "DNS"), ("web", "Internet")] {
                steps.append(CheckStep(id: id, title: title, state: .skipped, detail: "Not tried without a network."))
            }
            return steps
        }
        let beyondWorks = input.web == .open || input.resolves
        if let router = input.router {
            let replies = input.routerReplies == true
            steps.append(CheckStep(
                id: "router", title: "Router", state: replies || beyondWorks ? .ok : .failed,
                detail: replies ? "\(router) answers." : "\(router) does not answer ping\(beyondWorks ? ", but traffic gets past it" : "").",
                advice: replies || beyondWorks ? nil : "Restart the router, or move closer to the Wi-Fi."))
        } else {
            steps.append(CheckStep(id: "router", title: "Router", state: beyondWorks ? .ok : .failed,
                                   detail: "The network gave no router address.",
                                   advice: beyondWorks ? nil : "Renew the DHCP lease in System Settings › Network."))
        }
        steps.append(CheckStep(
            id: "dns", title: "DNS", state: input.resolves ? .ok : .failed,
            detail: input.resolves ? "Names are resolved." : "captive.apple.com could not be resolved.",
            advice: input.resolves ? nil : "Try another DNS server in Network Profiles, or disconnect the tunnel that sets DNS."))
        let vpnAdvice = input.tunnelCarryingAll.map { " All traffic goes through \($0): disconnect it and run the check again." } ?? ""
        switch input.web {
        case .open:
            steps.append(CheckStep(id: "web", title: "Internet", state: .ok, detail: "Apple's test page answers."))
        case .portal:
            steps.append(CheckStep(id: "web", title: "Internet", state: .warning,
                                   detail: "Something else answered instead of Apple's test page.",
                                   advice: "This network probably wants you to sign in: open a web page and accept its terms."))
        case .unreachable(let reason):
            steps.append(CheckStep(id: "web", title: "Internet", state: .failed, detail: reason,
                                   advice: "If the router is fine, the problem is usually your provider." + vpnAdvice))
        }
        return steps
    }

    /// Text to paste into a message to whoever runs the network.
    static func report(_ steps: [CheckStep], date: Date) -> String {
        let words: [CheckStep.State: String] = [.ok: "OK", .skipped: "SKIPPED", .warning: "WARNING", .failed: "FAILED"]
        let lines = steps.map { step in
            "\(words[step.state] ?? "") \(step.title): \(step.detail)" + (step.advice.map { "\n    \($0)" } ?? "")
        }
        return (["WireTunnels network check, \(date.formatted(date: .abbreviated, time: .standard))"] + lines).joined(separator: "\n")
    }
}

/// "Am I protected?", from this Mac's own route table and DNS settings. Nothing is sent.
nonisolated enum ProtectionCheckup {
    struct Tunnel: Sendable {
        let name: String
        let interface: String?
        let answering: Bool
        let killSwitch: Bool
    }

    struct DNSRoute: Sendable {
        let server: String
        /// The interface the route table sends it to; nil when there is no route.
        let interface: String?
    }

    struct Input: Sendable {
        /// Connected WireTunnels tunnels.
        let tunnels: [Tunnel]
        /// Interfaces of VPNs that are not ours.
        let otherVPNs: [String]
        let physicalInterface: String?
        /// Where public IPv4 and IPv6 traffic goes; nil when there is no route.
        let ipv4Interface: String?
        let ipv6Interface: String?
        let dns: [DNSRoute]
    }

    static func steps(_ input: Input) -> [CheckStep] {
        let ours = Set(input.tunnels.compactMap(\.interface))
        let vpn = ours.union(input.otherVPNs)
        guard !input.tunnels.isEmpty || !input.otherVPNs.isEmpty else {
            return [CheckStep(id: "vpn", title: "VPN", state: .warning, detail: "No VPN is connected.",
                              advice: "Your traffic goes straight through this network.")]
        }
        let names = input.tunnels.map(\.name) + input.otherVPNs
        var steps = [CheckStep(id: "vpn", title: "VPN", state: .ok, detail: "Connected: \(names.joined(separator: ", ")).")]
        let full = input.ipv4Interface.map(vpn.contains) ?? false
        steps.append(CheckStep(
            id: "ipv4", title: "IPv4 traffic", state: full ? .ok : .warning,
            detail: full ? "Public addresses are reached through the VPN."
                : "Public addresses are reached outside the VPN (\(input.ipv4Interface ?? "no route")).",
            advice: full ? nil : "This is expected for a split tunnel, which only carries its own networks."))
        if let ipv6 = input.ipv6Interface, ipv6 != "lo0" {
            let inside = vpn.contains(ipv6)
            steps.append(CheckStep(
                id: "ipv6", title: "IPv6 traffic", state: inside ? .ok : full ? .failed : .warning,
                detail: inside ? "Goes through the VPN." : "Goes outside the VPN (\(ipv6)).",
                advice: !inside && full ? "IPv6 leaks: add ::/0 to the tunnel, or use the fix offered on the tunnel." : nil))
        } else {
            steps.append(CheckStep(id: "ipv6", title: "IPv6 traffic", state: .ok, detail: "No IPv6 route, nothing can leak."))
        }
        let outside = input.dns.filter { $0.interface.map { !vpn.contains($0) && $0 != "lo0" } ?? false }
        let local = input.dns.filter { $0.interface == "lo0" }
        if !outside.isEmpty {
            steps.append(CheckStep(
                id: "dns", title: "DNS", state: full ? .failed : .warning,
                detail: "Asked outside the VPN: \(outside.map(\.server).joined(separator: ", ")).",
                advice: full ? "The network can see which names you look up: set DNS in the tunnel."
                    : "With a split tunnel, names are looked up on the normal network."))
        } else if !local.isEmpty {
            steps.append(CheckStep(id: "dns", title: "DNS", state: .warning,
                                   detail: "A resolver on this Mac answers (\(local[0].server)).",
                                   advice: "Where it forwards the questions cannot be seen from here."))
        } else {
            steps.append(CheckStep(id: "dns", title: "DNS", state: input.dns.isEmpty ? .skipped : .ok,
                                   detail: input.dns.isEmpty ? "No DNS server is configured." : "DNS goes through the VPN."))
        }
        let silent = input.tunnels.filter { !$0.answering }
        if !input.tunnels.isEmpty {
            steps.append(CheckStep(
                id: "handshake", title: "Server", state: silent.isEmpty ? .ok : .failed,
                detail: silent.isEmpty ? "Every tunnel's server answers."
                    : "No answer for: \(silent.map(\.name).joined(separator: ", ")).",
                advice: silent.isEmpty ? nil : "Reconnect the tunnel, or check the server."))
        }
        if full, !input.tunnels.isEmpty, input.ipv4Interface.map(ours.contains) == true {
            let armed = input.tunnels.contains { $0.interface == input.ipv4Interface && $0.killSwitch }
            steps.append(CheckStep(
                id: "killswitch", title: "If it drops", state: armed ? .ok : .warning,
                detail: armed ? "The kill switch is on." : "The kill switch is off: traffic would continue outside the VPN.",
                advice: armed ? nil : "Turn it on in the tunnel's Safety tab if that matters to you."))
        }
        return steps
    }
}

nonisolated enum PublicIP {
    /// Only an answer that is an IP address is shown.
    static func parse(_ text: String) -> String? {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, value, &v4) == 1 || inet_pton(AF_INET6, value, &v6) == 1 ? value : nil
    }
}
