import Foundation

/// A configuration profile that makes macOS ask an encrypted DNS server (DoH or DoT). The app only
/// writes the file: the user installs it, and removes it, in System Settings.
///
/// Apple's schema marks the `com.apple.dnsSettings.managed` payload deprecated as of macOS 27.
struct EncryptedDNSProfile: Equatable {
    enum Transport: String, CaseIterable, Identifiable {
        case https = "HTTPS", tls = "TLS"
        var id: String { rawValue }
        var displayName: String { self == .https ? "DNS over HTTPS" : "DNS over TLS" }
    }

    struct Invalid: LocalizedError {
        let errorDescription: String?
    }

    /// Fixed, so installing a new profile replaces the previous one.
    static let identifier = "com.fmdigitech.WireTunnels.encrypted-dns"

    var name: String
    var transport: Transport
    /// DoH: the https:// address of the resolver. DoT: its host name.
    var server: String
    /// Used to reach the server without asking another DNS for its name.
    var addresses: [String] = []
    /// Wi-Fi networks on which the Mac keeps its usual DNS.
    var excludedSSIDs: [String] = []

    static func preset(_ id: String, transport: Transport) -> EncryptedDNSProfile? {
        let servers = ["cloudflare": ("https://cloudflare-dns.com/dns-query", "one.one.one.one"),
                       "quad9": ("https://dns.quad9.net/dns-query", "dns.quad9.net"),
                       "google": ("https://dns.google/dns-query", "dns.google")]
        guard let names = servers[id], let provider = DNSPreset.all.first(where: { $0.id == id }) else { return nil }
        return EncryptedDNSProfile(name: provider.name, transport: transport,
                                   server: transport == .https ? names.0 : names.1, addresses: provider.servers)
    }

    var problem: String? {
        switch transport {
        case .https:
            guard let url = URL(string: server), url.scheme == "https", url.host?.isEmpty == false else {
                return "Enter the resolver's https:// address."
            }
        case .tls:
            let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
            guard server.contains("."), server.unicodeScalars.allSatisfy(allowed.contains) else {
                return "Enter the resolver's host name, like dns.example.com."
            }
        }
        if NetworkProfile.parseDNSServers(addresses.joined(separator: " ")) != addresses {
            return "The server addresses must be at most \(NetworkProfile.maxDNSServers) IP addresses."
        }
        return nil
    }

    func data() throws -> Data {
        if let problem { throw Invalid(errorDescription: problem) }
        var settings: [String: Any] = ["DNSProtocol": transport.rawValue]
        settings[transport == .https ? "ServerURL" : "ServerName"] = server
        if !addresses.isEmpty { settings["ServerAddresses"] = addresses }

        let title = "Encrypted DNS (\(name))"
        var payload: [String: Any] = [
            "PayloadType": "com.apple.dnsSettings.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": Self.identifier + ".settings",
            "PayloadUUID": UUID().uuidString,
            "PayloadDisplayName": title,
            "DNSSettings": settings,
        ]
        if !excludedSSIDs.isEmpty {
            payload["OnDemandRules"] = [
                ["InterfaceTypeMatch": "WiFi", "SSIDMatch": excludedSSIDs, "Action": "Disconnect"],
                ["Action": "Connect"],
            ] as [[String: Any]]
        }
        let profile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": Self.identifier,
            "PayloadUUID": UUID().uuidString,
            "PayloadDisplayName": title,
            "PayloadDescription": "Written by WireTunnels. Remove it in System Settings to go back to your usual DNS.",
            "PayloadScope": "System",
            "PayloadContent": [payload],
        ]
        return try PropertyListSerialization.data(fromPropertyList: profile, format: .xml, options: 0)
    }
}
