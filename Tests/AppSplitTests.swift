import Foundation

@main
struct AppSplitTests {
    static func check(_ condition: Bool, _ message: String) {
        if !condition { print("FAIL: \(message)"); exit(1) }
    }

    static func main() {
        let config = """
        [Interface]
        PrivateKey = KEY
        Address = 10.8.0.2/32
        DNS = 10.8.0.1
        table = auto
        PostUp = true

        [Peer]
        PublicKey = PUB
        AllowedIPs = 0.0.0.0/0, ::/0
        DNS = not-an-interface-key
        """
        let out = AppSplit.rewrite(config).components(separatedBy: "\n")
        check(out[0] == "[Interface]" && out[1] == "Table = off", "Table = off comes right after [Interface]")
        check(!out.contains("DNS = 10.8.0.1"), "the interface DNS is dropped")
        check(!out.contains("table = auto") && out.filter { $0.lowercased().hasPrefix("table") }.count == 1, "any other Table is replaced")
        check(out.contains("DNS = not-an-interface-key") && out.contains("AllowedIPs = 0.0.0.0/0, ::/0")
              && out.contains("PostUp = true"), "everything else, even outside [Interface], is kept")
        check(AppSplit.rewrite(AppSplit.rewrite(config)) == AppSplit.rewrite(config), "rewriting twice changes nothing")
        check(AppSplit.rewrite("garbage") == "garbage", "no [Interface], no change")

        check(AppSplit.scopedRouteArguments(cidr: "0.0.0.0/0", interface: "utun6")
              == ["-inet", "default", "-ifscope", "utun6", "-interface", "utun6"], "v4 scoped default")
        check(AppSplit.scopedRouteArguments(cidr: "::/0", interface: "utun6").first == "-inet6", "v6 scoped default")
        check(AppSplit.isScopedDefault(cidr: "::/0") && !AppSplit.isScopedDefault(cidr: "10.0.0.0/8"),
              "only the two defaults can be scoped routes")

        check(AppSplit.isRouteAlreadyGone(output: "route: bad interface name", onInterface: true)
              && !AppSplit.isRouteAlreadyGone(output: "route: bad interface name", onInterface: false),
              "a vanished interface is only fine for a route on it")
        // What `route` prints for a host route on a utun that is gone (#52).
        check(AppSplit.isRouteAlreadyGone(output: "route: bad address: utun6", onInterface: true)
              && !AppSplit.isRouteAlreadyGone(output: "route: bad address: utun6", onInterface: false),
              "a host route on a vanished interface is gone too")
        check(AppSplit.dnsRouteCIDRs(servers: ["10.0.0.1", "1.1.1.1", "lan"], allowedIPs: [" 10.0.0.0/24"]) == ["10.0.0.1/32"],
              "only DNS servers inside AllowedIPs get a route")

        check(AppSplit.isValidAppID("com.apple.curl") && AppSplit.isValidAppID("org.mozilla.firefox"), "real ids pass")
        check(!AppSplit.isValidAppID("") && !AppSplit.isValidAppID("a b") && !AppSplit.isValidAppID("a;b")
              && !AppSplit.isValidAppID(String(repeating: "a", count: 256)), "odd ids are refused")

        let office = ["10.0.0.0/24", "10.8.0.0/24"]
        let rules = AppSplit.proxyRules([(["com.apple.curl", "bad id"], "utun7", office),
                                         (["com.apple.curl"], nil, ["192.168.50.0/24", " "])])
        check(rules.keys.sorted() == ["com.apple.curl"], "bad ids are dropped")
        check(rules["com.apple.curl"] == [AppSplit.Rule(interface: "utun7", ranges: office),
                                          AppSplit.Rule(interface: "", ranges: ["192.168.50.0/24"])],
              "one rule per tunnel; a tunnel that is down has an empty interface")
        check(AppSplit.proxyRules([]).isEmpty, "no tunnels, no rules")
        check(AppSplit.Rule(plist: rules["com.apple.curl"]![0].plist) == rules["com.apple.curl"]![0], "a rule survives the plist")
        check(AppSplit.Rule(plist: ["interface": 1]) == nil, "a malformed rule is refused")

        let all = rules["com.apple.curl"]!
        check(AppSplit.rule(for: "10.0.0.22", in: all)?.interface == "utun7", "TrueNAS goes to the tunnel")
        check(AppSplit.rule(for: "10.8.0.1", in: all)?.interface == "utun7", "the second range too")
        check(AppSplit.rule(for: "192.168.50.9", in: all)?.interface == "", "a range of a tunnel that is down blocks")
        check(AppSplit.rule(for: "1.1.1.1", in: all) == nil && AppSplit.rule(for: "10.0.1.1", in: all) == nil,
              "everything else uses the normal network")
        check(AppSplit.rule(for: "example.com", in: all) == nil, "a name matches nothing")

        func inside(_ cidr: String, _ host: String) -> Bool { AppSplit.contains(cidr: cidr, host: host) }
        check(inside("0.0.0.0/0", "8.8.8.8") && !inside("0.0.0.0/0", "2001:db8::1"), "a v4 default covers v4 only")
        check(inside("::/0", "2001:db8::1") && !inside("::/0", "8.8.8.8"), "a v6 default covers v6 only")
        check(inside("10.0.0.22", "10.0.0.22") && !inside("10.0.0.22", "10.0.0.23"), "a bare address is a host route")
        check(inside("10.0.0.0/23", "10.0.1.200") && !inside("10.0.0.0/23", "10.0.2.1"), "prefixes that are not a multiple of 8")
        check(inside("fd00::/8", "fd12:3456::1") && !inside("fd00::/8", "fe80::1"), "v6 prefixes")
        check(inside("10.0.0.0/24", "::ffff:10.0.0.5") && inside("10.0.0.0/24", "10.0.0.5%en0"), "v4-mapped and zoned literals")
        check(!inside("10.0.0.0/33", "10.0.0.1") && !inside("10.0.0.0/x", "10.0.0.1") && !inside("junk", "10.0.0.1"),
              "bad CIDRs match nothing")

        let apps = ["com.termius-dmg.mac": all]
        check(AppSplit.rules(forApp: "com.termius-dmg.mac.helper.Renderer", in: apps) != nil, "helper of a chosen app matches")
        check(AppSplit.rules(forApp: "com.termius-dmg.mac", in: apps) != nil, "the app itself matches")
        check(AppSplit.rules(forApp: "com.termius-dmg.macro", in: apps) == nil, "a longer name is not a helper")
        check(AppSplit.rules(forApp: "com.spotify.client", in: apps) == nil, "other apps do not match")

        print("PASS: app split config, scoped routes and app ids")
    }
}
