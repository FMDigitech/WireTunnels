import Foundation

/// wtd's API is plain HTTP, protected by the tunnel alone. A server token therefore leaves this
/// Mac only while the route to the server's VPN address goes through this server's own tunnel,
/// and never through a proxy.
enum ServerTokenChannel {
    static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]
        return URLSession(configuration: configuration)
    }()

    @MainActor
    static func require(serverAddress: String, tunnelName: String) async throws {
        let tunnel = AppIntentBridge.tunnelManager?.tunnels.first { $0.name == tunnelName }
        let own = tunnel?.isActive == true ? tunnel?.address ?? [] : []
        let through = await Task.detached {
            guard !own.isEmpty, let route = ServerSetup.endpointRoute(host: serverAddress) else { return false }
            return ServerSetup.leavesThroughTunnel(routeInterface: route.interfaceName,
                interfaceAddresses: InterfaceAddressCollector.addresses(on: [route.interfaceName]), tunnelAddresses: own)
        }.value
        guard through else {
            throw ServerSetupError.invalid("Connect the tunnel to this server first: this Mac sends its access token only inside it")
        }
    }
}
