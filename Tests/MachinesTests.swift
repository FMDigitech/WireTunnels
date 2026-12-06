import Foundation

@main
struct MachinesTests {
    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            print("FAIL: \(message)")
            exit(1)
        }
    }

    static func main() {
        let config = """
        # comment
        Include work/*.conf

        Host nas storage
            HostName=192.168.1.5
            User admin

        Host vps
          hostname "vps.example.net"
          port 2222
          ProxyJump bastion

        Host *.internal !secret.internal
          User ops
        Host db.internal secret.internal

        Match host nas
          User nobody

        Host *
          User fallback
          Port 22
        """
        let included = ["work/*.conf": ["Host build\n  HostName %h.lan\n  ProxyCommand ssh -W %h:%p gate\n"]]
        let hosts = SSHConfigParser.hosts(config) { included[$0] ?? [] }
        let byAlias = Dictionary(uniqueKeysWithValues: hosts.map { ($0.alias, $0) })
        expect(hosts.map(\.alias) == ["build", "nas", "storage", "vps", "db.internal", "secret.internal"],
               "concrete aliases only, in file order: \(hosts.map(\.alias))")
        expect(byAlias["nas"]?.hostName == "192.168.1.5" && byAlias["nas"]?.user == "admin" && byAlias["nas"]?.port == 22,
               "key=value, first value wins over Host * and Match is ignored: \(String(describing: byAlias["nas"]))")
        expect(byAlias["vps"]?.hostName == "vps.example.net" && byAlias["vps"]?.port == 2222, "quotes, any case")
        expect(byAlias["vps"]?.jump == "bastion" && byAlias["vps"]?.user == "fallback", "jump host and wildcard default")
        expect(byAlias["build"]?.hostName == "build.lan" && byAlias["build"]?.jump != nil, "included file, %h, ProxyCommand")
        expect(byAlias["db.internal"]?.user == "ops", "pattern block applies")
        expect(byAlias["secret.internal"]?.user == "fallback", "negated pattern does not")
        expect(byAlias["db.internal"]?.hostName == "db.internal", "without HostName the alias is the address")
        expect(SSHConfigParser.hosts("Include loop\nHost a\n") { _ in ["Include loop\n"] }.map(\.alias) == ["a"],
               "an include loop ends")

        // After an Include, the lines belong to the block the Include is in, as ssh reads them.
        let after = SSHConfigParser.hosts("Include more\nUser global\nHost a\n  Include more\n  Port 2200\n") { _ in
            ["Host extra\n  HostName extra.lan\nMatch all\n"]
        }
        let a = after.first { $0.alias == "a" }, extra = after.first { $0.alias == "extra" }
        expect(a?.port == 2200 && a?.user == "global", "the including block goes on: \(String(describing: a))")
        expect(extra?.port == 22 && extra?.user == "global", "the included block does not take them: \(String(describing: extra))")

        let arp = """
        router.lan (192.168.1.1) at 0:11:22:a:bb:c on en0 ifscope [ethernet]
        ? (192.168.1.20) at aa:bb:cc:dd:ee:ff on en0 ifscope permanent [ethernet]
        ? (192.168.1.30) at (incomplete) on en0 ifscope [ethernet]
        ? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
        mdns.mcast.net (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
        router.lan (192.168.1.1) at 0:11:22:a:bb:c on en0 ifscope [ethernet]
        ? (10.0.0.9) at 02:00:00:00:00:01 on en5 ifscope [ethernet]
        """
        let devices = ARPParser.devices(arp)
        expect(devices.map(\.ip) == ["10.0.0.9", "192.168.1.1", "192.168.1.20"], "real machines, once, sorted: \(devices.map(\.ip))")
        expect(devices[1].mac == "00:11:22:0a:bb:0c" && devices[1].name == "router.lan", "short MAC bytes are padded")
        expect(devices[2].name == nil && devices[2].interface == "en0", "unknown names are nil")

        let sweep = ARPParser.sweep(around: "192.168.1.20")
        expect(sweep.count == 253 && !sweep.contains("192.168.1.20") && !sweep.contains("192.168.1.255"), "the /24 without ourselves")
        expect(ARPParser.sweep(around: "8.8.8.8").isEmpty && ARPParser.sweep(around: "nonsense").isEmpty,
               "only private networks are swept")
        expect(ARPParser.sweep(around: "10.1.2.3").first == "10.1.2.1" && !ARPParser.sweep(around: "172.20.0.4").isEmpty, "RFC 1918")
        print("PASS: SSH hosts and local devices are read, and only private networks are swept")
    }
}
