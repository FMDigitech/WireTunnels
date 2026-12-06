import Foundation

@main
struct HopChainTests {
    static func check(_ condition: Bool, _ message: String) {
        if !condition { print("FAIL: \(message)"); exit(1) }
    }

    static func main() {
        let hop = UUID(), exit = UUID(), other = UUID()
        let chain = HopChain(hopTunnelID: hop, exitTunnelID: exit)
        let disabled = HopChain(hopTunnelID: hop, exitTunnelID: exit, isEnabled: false)

        check(HopChain.running([chain], active: [hop, exit]) == [chain], "both legs up is a running chain")
        check(HopChain.running([chain], active: [exit]).isEmpty && HopChain.running([disabled], active: [hop, exit]).isEmpty,
              "one leg, or a disabled chain, is not")

        check(HopChain.orphaned([chain], active: [exit]) == [chain], "the exit left alone after its hop fell")
        check(HopChain.orphaned([chain], active: [hop, exit]).isEmpty && HopChain.orphaned([chain], active: [hop]).isEmpty
              && HopChain.orphaned([chain], active: []).isEmpty, "nothing to stop otherwise")
        check(HopChain.orphaned([], active: [exit]).isEmpty, "an exit connected on its own is left alone")

        let phases = HopChain.restartPhases([exit, other, hop], running: [chain])
        check(phases.first == [hop] && phases.then == [exit, other], "hops restart first")
        check(HopChain.restartPhases([exit, hop], running: []).then == [exit, hop], "no chain, no order")

        check(HopChain.hostCIDR("203.0.113.7") == "203.0.113.7/32" && HopChain.hostCIDR("2001:db8::1") == "2001:db8::1/128",
              "the chain route is a host route for both families")
        let office = ["10.0.0.0/24"], everything = ["0.0.0.0/0", "::/0"]
        func needs(_ server: String, _ hop: [String], _ exit: [String]) -> Bool {
            HopChain.needsHopServerRoute(hopServer: server, hopAllowedIPs: hop, exitAllowedIPs: exit)
        }
        check(needs("203.0.113.7", office, everything) && needs("203.0.113.7", office, ["0.0.0.0/1", "128.0.0.0/1"])
              && needs("2001:db8::1", office, everything), "a full-tunnel exit over a split hop keeps the hop's server outside")
        check(needs("203.0.113.7", office, ["203.0.112.0/23"]), "so does an exit that only covers the hop's server")
        check(!needs("203.0.113.7", office, ["10.66.0.0/24", "203.0.114.0/24"]), "a split exit elsewhere needs nothing")
        check(!needs("203.0.113.7", everything, everything), "wg-quick routes the server of a hop that takes everything")
        check(!needs("vpn.example.org", office, everything), "only a resolved address can be routed")

        print("PASS: a chain's exit is stopped without its hop, hops restart first")
    }
}
