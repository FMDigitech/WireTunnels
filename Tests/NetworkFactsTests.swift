import Foundation

@main
struct NetworkFactsTests {
    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            print("FAIL: \(message)")
            exit(1)
        }
    }

    static func facts(_ name: String? = "Home", interface: String? = "en0", kind: NetworkFacts.Link = .wifi,
                      address: String? = "192.168.1.20", router: String? = "192.168.1.1",
                      dns: [String] = ["192.168.1.1"], vpns: [NetworkFacts.VPN] = [],
                      own: Set<String> = []) -> NetworkFacts {
        NetworkFacts(link: kind, interface: interface, wifiName: name, address: address, router: router,
                     dnsServers: dns, vpns: vpns, ownInterfaces: own)
    }

    static func kinds(_ old: NetworkFacts, _ new: NetworkFacts) -> [NetworkEvent.Kind] {
        NetworkFacts.events(from: old, to: new, at: Date()).map(\.kind)
    }

    static func main() {
        // Only interfaces that carry a routable address count as a VPN.
        let vpns = NetworkFacts.vpns(in: [
            "en0": ["192.168.1.20"], "lo0": ["127.0.0.1"], "utun0": ["fe80::1"], "utun1": ["fd74:1::2", "fe80::2"],
            "utun4": ["10.8.0.2"], "utun5": ["2001:db8::2"], "ipsec0": ["10.0.0.9"], "utun6": ["169.254.3.1"]
        ])
        expect(vpns.map(\.interface) == ["ipsec0", "utun4", "utun5"], "system utun interfaces are not VPNs: \(vpns)")

        let home = facts()
        expect(kinds(home, home).isEmpty, "nothing changed, nothing recorded")
        expect(kinds(home, facts("Cafe", router: "10.0.0.1", dns: ["10.0.0.1"])) == [.network, .dns], "another Wi-Fi")
        expect(kinds(home, facts(address: "192.168.1.21")) == [.network], "a new address on the same network")
        expect(kinds(home, facts(dns: ["1.1.1.1"])) == [.dns], "DNS alone")
        let offline = facts(nil, interface: nil, kind: .none, address: nil, router: nil, dns: [])
        expect(NetworkFacts.events(from: home, to: offline, at: Date()).first?.title == "Network lost", "offline")
        let named = NetworkFacts.events(from: offline, to: home, at: Date()).first
        expect(named?.title == "Connected to Wi-Fi “Home”", "the network is named: \(named?.title ?? "nil")")
        // Without Location permission the name is unknown.
        expect(NetworkFacts.events(from: offline, to: facts(nil), at: Date()).first?.title == "Connected to Wi-Fi", "no name")

        let tailscale = NetworkFacts.VPN(interface: "utun5", address: "100.64.0.2")
        expect(kinds(home, facts(vpns: [tailscale])) == [.vpnUp], "another VPN appears")
        expect(kinds(facts(vpns: [tailscale]), home) == [.vpnDown], "and disappears")
        let ours = NetworkFacts.VPN(interface: "utun4", address: "10.8.0.2")
        expect(kinds(home, facts(vpns: [ours], own: ["utun4"])).isEmpty, "our tunnel is not another VPN")
        expect(kinds(facts(vpns: [ours], own: ["utun4"]), home).isEmpty, "nor when it disconnects")
        expect(kinds(facts(vpns: [ours]), facts(vpns: [ours], own: ["utun4"])).isEmpty,
               "learning that an interface is ours is not a VPN dropping")
        expect(facts(vpns: [ours, tailscale], own: ["utun4"]).externalVPNs == [tailscale], "external VPNs only")

        // History survives a round trip and keeps the newest entries.
        let events = (0..<600).map { NetworkEvent(time: Date(timeIntervalSince1970: Double($0)), kind: .network, title: "\($0)", detail: "") }
        let kept = NetworkEvent.adding(events, to: [])
        expect(kept.count == NetworkEvent.limit && kept.first?.title == "599", "newest first, capped")
        let data = try! JSONEncoder().encode(kept)
        expect(try! JSONDecoder().decode([NetworkEvent].self, from: data) == kept, "stored and read back")
        print("PASS: network changes become history entries, system interfaces are ignored and our tunnels are not reported as other VPNs")
    }
}
