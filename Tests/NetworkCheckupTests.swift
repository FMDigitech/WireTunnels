import Foundation

@main
struct NetworkCheckupTests {
    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            print("FAIL: \(message)")
            exit(1)
        }
    }

    static func connectivity(address: String? = "192.168.1.20", router: String? = "192.168.1.1", routerReplies: Bool? = true,
                             resolves: Bool = true, web: ConnectivityCheckup.Web = .open,
                             tunnel: String? = nil) -> [CheckStep] {
        ConnectivityCheckup.steps(.init(network: "Wi-Fi “Home”", address: address, router: router,
                                        routerReplies: routerReplies, resolves: resolves, web: web, tunnelCarryingAll: tunnel))
    }

    static func protection(tunnels: [ProtectionCheckup.Tunnel] = [.init(name: "Office", interface: "utun4", answering: true, killSwitch: true)],
                           others: [String] = [], ipv4: String? = "utun4", ipv6: String? = nil,
                           dns: [ProtectionCheckup.DNSRoute] = [.init(server: "10.0.0.1", interface: "utun4")]) -> [CheckStep] {
        ProtectionCheckup.steps(.init(tunnels: tunnels, otherVPNs: others, physicalInterface: "en0",
                                      ipv4Interface: ipv4, ipv6Interface: ipv6, dns: dns))
    }

    static func state(_ id: String, _ steps: [CheckStep]) -> CheckStep.State? { steps.first { $0.id == id }?.state }

    static func main() {
        let healthy = connectivity()
        expect(healthy.allSatisfy { $0.state == .ok }, "all good: \(healthy)")
        expect(CheckStep.worst(healthy) == .ok, "verdict")

        let noLink = connectivity(address: nil, router: nil, routerReplies: nil, resolves: false, web: .unreachable("offline"))
        expect(state("link", noLink) == .failed && state("dns", noLink) == .skipped && state("web", noLink) == .skipped,
               "without a network the rest is not tried: \(noLink)")
        expect(state("link", connectivity(address: "169.254.10.2")) == .failed, "a self-assigned address means DHCP did not answer")

        // Many routers ignore ping: only a problem when nothing beyond them works either.
        expect(state("router", connectivity(routerReplies: false)) == .ok, "web works, the router just ignores ping")
        expect(state("router", connectivity(routerReplies: false, resolves: false, web: .unreachable("timed out"))) == .failed,
               "nothing works and the router is silent")
        let dnsDown = connectivity(resolves: false, web: .unreachable("no host"))
        expect(state("dns", dnsDown) == .failed && dnsDown.first { $0.id == "dns" }?.advice != nil, "DNS with advice")
        expect(state("web", connectivity(web: .portal)) == .warning, "a sign-in page")
        let vpn = connectivity(web: .unreachable("timed out"), tunnel: "Office")
        expect(vpn.first { $0.id == "web" }?.advice?.contains("Office") == true, "suggest disconnecting the tunnel carrying everything")

        let report = ConnectivityCheckup.report(dnsDown, date: Date(timeIntervalSince1970: 0))
        expect(report.contains("WireTunnels network check") && report.contains("FAILED") && report.contains("DNS"), "report: \(report)")

        // Am I protected?
        let safe = protection()
        expect(CheckStep.worst(safe) == .ok, "full tunnel, DNS inside, kill switch: \(safe)")
        let none = protection(tunnels: [], ipv4: "en0", dns: [.init(server: "192.168.1.1", interface: "en0")])
        expect(state("vpn", none) == .warning && none.count == 1, "nothing connected is said plainly: \(none)")
        expect(state("ipv4", protection(ipv4: "en0")) == .warning, "split tunnel")
        expect(state("ipv6", protection(ipv6: "en0")) == .failed, "IPv6 leaves a full tunnel")
        expect(state("ipv6", protection(ipv4: "en0", ipv6: "en0")) == .warning, "IPv6 outside a split tunnel is not a leak")
        expect(state("ipv6", protection(ipv6: "utun4")) == .ok, "IPv6 inside")
        expect(state("dns", protection(dns: [.init(server: "192.168.1.1", interface: "en0")])) == .failed, "DNS leak")
        expect(state("dns", protection(ipv4: "en0", dns: [.init(server: "192.168.1.1", interface: "en0")])) == .warning,
               "split tunnel DNS")
        expect(state("dns", protection(dns: [.init(server: "127.0.0.1", interface: "lo0")])) == .warning,
               "a local resolver cannot be followed")
        expect(state("handshake", protection(tunnels: [.init(name: "Office", interface: "utun4", answering: false, killSwitch: true)])) == .failed,
               "silent server")
        expect(state("killswitch", protection(tunnels: [.init(name: "Office", interface: "utun4", answering: true, killSwitch: false)])) == .warning,
               "full tunnel without kill switch")
        let foreign = protection(tunnels: [], others: ["utun5"], ipv4: "utun5", dns: [.init(server: "100.100.100.100", interface: "utun5")])
        expect(state("vpn", foreign) == .ok && state("ipv4", foreign) == .ok, "another VPN carries everything: \(foreign)")

        expect(PublicIP.parse(" 203.0.113.9\n") == "203.0.113.9" && PublicIP.parse("2001:db8::1") == "2001:db8::1", "addresses")
        expect(PublicIP.parse("<html>hello</html>") == nil, "anything else is not shown")
        print("PASS: connectivity and protection checks give the right verdicts and advice")
    }
}
