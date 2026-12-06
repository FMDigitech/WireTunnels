import Combine
import Darwin
import Foundation

/// Measures what the checkups judge. Everything runs only when the user presses a button.
@MainActor
final class NetworkCheckupManager: ObservableObject {
    /// Apple's own captive-portal page, the one macOS fetches to see whether a network is open.
    static let testHost = "captive.apple.com"

    @Published private(set) var connectivity: [CheckStep] = []
    @Published private(set) var connectivityDate: Date?
    @Published private(set) var protection: [CheckStep] = []
    @Published private(set) var isCheckingConnectivity = false
    @Published private(set) var isCheckingProtection = false
    @Published private(set) var publicIP: String?
    @Published private(set) var isCheckingPublicIP = false

    func checkConnectivity(wifiName: String?, tunnels: [Tunnel]) async {
        guard !isCheckingConnectivity else { return }
        isCheckingConnectivity = true
        defer { isCheckingConnectivity = false }
        let facts = NetworkFactsReader.read(wifiName: wifiName, ownInterfaces: [])
        let router = facts?.router
        let carrying = await Task.detached { RouteLookupService.interface(for: "1.1.1.1", family: .ipv4) }.value
        let name = tunnels.first { $0.isActive && $0.interfaceName != nil && $0.interfaceName == carrying }?.name
        async let replies: Bool? = Task.detached {
            router.map { !PingService.measureLatency(host: $0, count: 2, timeoutSeconds: 3).isEmpty }
        }.value
        async let resolves = Task.detached { Self.resolves(Self.testHost) }.value
        async let web = Self.fetchTestPage()
        let input = ConnectivityCheckup.Input(
            network: facts?.networkName ?? "No network", address: facts?.address, router: router,
            routerReplies: await replies, resolves: await resolves, web: await web, tunnelCarryingAll: name)
        connectivity = ConnectivityCheckup.steps(input)
        connectivityDate = Date()
    }

    /// Route table and DNS settings only: nothing is sent.
    func checkProtection(wifiName: String?, tunnels: [Tunnel]) async {
        guard !isCheckingProtection else { return }
        isCheckingProtection = true
        defer { isCheckingProtection = false }
        let active = tunnels.filter(\.isActive)
        let facts = NetworkFactsReader.read(wifiName: wifiName,
                                            ownInterfaces: Set(active.compactMap(\.interfaceName)))
        let servers = facts?.dnsServers ?? []
        let routes = await Task.detached {
            let dns = servers.map {
                ProtectionCheckup.DNSRoute(server: $0, interface: RouteLookupService.interface(
                    for: $0, family: $0.contains(":") ? .ipv6 : .ipv4))
            }
            return (ipv4: RouteLookupService.interface(for: "1.1.1.1", family: .ipv4),
                    ipv6: RouteLookupService.interface(for: "2606:4700:4700::1111", family: .ipv6), dns: dns)
        }.value
        protection = ProtectionCheckup.steps(.init(
            tunnels: active.map { tunnel in
                ProtectionCheckup.Tunnel(
                    name: tunnel.name, interface: tunnel.interfaceName,
                    answering: !HandshakeHealth.isUnanswered(
                        isActive: true, connectedAt: tunnel.connectedAt, lastHandshake: tunnel.lastHandshake,
                        rxBytes: tunnel.rxBytes, txBytes: tunnel.txBytes),
                    killSwitch: tunnel.isKillSwitchEnabled)
            },
            otherVPNs: facts?.externalVPNs.map(\.interface) ?? [], physicalInterface: facts?.interface,
            ipv4Interface: routes.ipv4, ipv6Interface: routes.ipv6, dns: routes.dns))
    }

    /// Asks the address the user chose what public IP it sees. There is no built-in one.
    func checkPublicIP(address: String) async {
        guard !isCheckingPublicIP else { return }
        guard let url = URL(string: address.trimmingCharacters(in: .whitespaces)), url.scheme == "https" else {
            publicIP = "Enter an https:// address that answers with your IP and nothing else."
            return
        }
        isCheckingPublicIP = true
        defer { isCheckingPublicIP = false }
        do {
            let (data, _) = try await Self.session.data(from: url)
            publicIP = PublicIP.parse(String(decoding: data.prefix(200), as: UTF8.self))
                .map { "That server sees you as \($0)." } ?? "The answer was not an IP address."
        } catch {
            publicIP = error.localizedDescription
        }
    }

    private static var session: URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 8
        configuration.timeoutIntervalForResource = 8
        return URLSession(configuration: configuration)
    }

    private static func fetchTestPage() async -> ConnectivityCheckup.Web {
        guard let url = URL(string: "http://\(testHost)/hotspot-detect.html") else { return .unreachable("Bad address") }
        do {
            let (data, response) = try await session.data(from: url)
            let ok = (response as? HTTPURLResponse)?.statusCode == 200
                && String(decoding: data.prefix(200), as: UTF8.self).contains("Success")
            return ok ? .open : .portal
        } catch {
            return .unreachable(error.localizedDescription)
        }
    }

    private nonisolated static func resolves(_ host: String) -> Bool {
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, nil, nil, &result)
        if let result { freeaddrinfo(result) }
        return status == 0
    }
}
