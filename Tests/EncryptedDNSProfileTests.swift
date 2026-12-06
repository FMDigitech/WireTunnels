import Foundation

@main
struct EncryptedDNSProfileTests {
    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            print("FAIL: \(message)")
            exit(1)
        }
    }

    static func read(_ profile: EncryptedDNSProfile) -> (top: [String: Any], payload: [String: Any]) {
        let data = try! profile.data()
        let top = try! PropertyListSerialization.propertyList(from: data, format: nil) as! [String: Any]
        return (top, (top["PayloadContent"] as! [[String: Any]])[0])
    }

    static func main() {
        var profile = EncryptedDNSProfile.preset("quad9", transport: .https)!
        expect(profile.problem == nil, "presets are valid: \(profile.problem ?? "")")
        var (top, payload) = read(profile)
        expect(top["PayloadType"] as? String == "Configuration" && top["PayloadScope"] as? String == "System",
               "a device profile")
        expect(payload["PayloadType"] as? String == "com.apple.dnsSettings.managed", "payload type")
        var settings = payload["DNSSettings"] as! [String: Any]
        expect(settings["DNSProtocol"] as? String == "HTTPS" && settings["ServerURL"] as? String == "https://dns.quad9.net/dns-query"
               && settings["ServerName"] == nil, "DoH names a URL only")
        expect((settings["ServerAddresses"] as? [String])?.contains("9.9.9.9") == true, "bootstrap addresses")
        expect(payload["OnDemandRules"] == nil, "without exclusions it always applies")
        // Installing a second one must replace the first, not add to it.
        expect(top["PayloadIdentifier"] as? String == read(profile).top["PayloadIdentifier"] as? String
               && top["PayloadUUID"] as? String != read(profile).top["PayloadUUID"] as? String, "stable identifier")

        profile = EncryptedDNSProfile.preset("cloudflare", transport: .tls)!
        profile.excludedSSIDs = ["Home", "Office <5G> & co"]
        (top, payload) = read(profile)
        settings = payload["DNSSettings"] as! [String: Any]
        expect(settings["DNSProtocol"] as? String == "TLS" && settings["ServerName"] as? String == "one.one.one.one"
               && settings["ServerURL"] == nil, "DoT names a host only")
        let rules = payload["OnDemandRules"] as! [[String: Any]]
        expect(rules.count == 2 && rules[0]["Action"] as? String == "Disconnect" && rules[0]["InterfaceTypeMatch"] as? String == "WiFi"
               && rules[0]["SSIDMatch"] as? [String] == ["Home", "Office <5G> & co"] && rules[1]["Action"] as? String == "Connect",
               "off on the named networks, on elsewhere")

        for (transport, server) in [(EncryptedDNSProfile.Transport.https, "http://dns.example.com/q"), (.https, "dns.example.com"),
                                    (.https, ""), (.tls, "https://dns.example.com"), (.tls, "1.2 3"), (.tls, "")] {
            let bad = EncryptedDNSProfile(name: "Mine", transport: transport, server: server)
            expect(bad.problem != nil && (try? bad.data()) == nil, "\(transport) \(server) is refused")
        }
        expect(EncryptedDNSProfile(name: "Mine", transport: .tls, server: "dns.example.com", addresses: ["nope"]).problem != nil,
               "addresses must be IP addresses")
        let custom = EncryptedDNSProfile(name: "Mine", transport: .tls, server: "dns.example.com")
        expect(custom.problem == nil && (read(custom).payload["DNSSettings"] as! [String: Any])["ServerAddresses"] == nil,
               "addresses are optional")
        expect(EncryptedDNSProfile.preset("unknown", transport: .tls) == nil, "unknown preset")
        print("PASS: the encrypted DNS profile is well formed and refuses incomplete servers")
    }
}
