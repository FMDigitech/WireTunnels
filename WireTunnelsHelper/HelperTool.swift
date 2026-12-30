import Darwin
import Darwin.membership
import Foundation
import Security

private let helperVersionNumber = "1.2.2"
private let helperProtocolRevisionValue = "ethernet-subnets-v1-helper-tools-profile-dns-awg-engine-marker-proxy-flush-listening-ports-profile-firewall-user-kill-switch-app-split-routes-6-inventory-block-option"
private let applicationIdentifier = "com.fmdigitech.WireTunnels"
private let applicationTeamIdentifier = "48W4Z4X56T"
private let clientCodeRequirement = """
anchor apple generic and identifier "\(applicationIdentifier)" and \
certificate leaf[subject.OU] = "\(applicationTeamIdentifier)"
"""
private let systemRoot = URL(fileURLWithPath: "/Library/Application Support/WireTunnels")
private let systemBinDir = systemRoot.appendingPathComponent("bin", isDirectory: true)
private let runtimeConfigDir = systemRoot.appendingPathComponent("runtime", isDirectory: true)
private let managedRoot = systemRoot.appendingPathComponent("managed", isDirectory: true)
private let managedConfigDir = managedRoot.appendingPathComponent("configs", isDirectory: true)
private let managedMetadataDir = managedRoot.appendingPathComponent("metadata", isDirectory: true)
private let managedMetadataFile = managedMetadataDir.appendingPathComponent("tunnels.json", isDirectory: false)
private let managedConnectedUsersFile = managedMetadataDir.appendingPathComponent("connected-users.json", isDirectory: false)
private let systemSettingsFile = managedMetadataDir.appendingPathComponent("settings.json", isDirectory: false)
private let legacySystemRoot = URL(fileURLWithPath: "/Library/Application Support/WireguardTunnels")
private let legacyRuntimeConfigDirs = [
    legacySystemRoot.appendingPathComponent("runtime", isDirectory: true),
    legacySystemRoot.appendingPathComponent("wireguard", isDirectory: true)
]
private let maximumConfigSize = 1024 * 1024

// The helper installs the tools from its own bundle and checks them against these anchors.
// Mach-O tools must be signed by the same team the XPC client check requires; wg-quick is
// pinned to the hash generated when the helper was built (Scripts/generate_tool_anchors.sh).
private let toolInstaller = ToolInstaller(
    tools: [
        ToolInstaller.Tool(name: "wg", check: .codeSignature(requirement: toolRequirement("wg"))),
        ToolInstaller.Tool(name: "wireguard-go", check: .codeSignature(requirement: toolRequirement("wireguard-go"))),
        ToolInstaller.Tool(name: "wg-quick", check: .sha256(ToolAnchors.wgQuickSHA256)),
        // The AmneziaWG counterparts: same checks, so awg-quick is pinned to its patched hash
        // and the Mach-O tools to the team's signature under their own identifier.
        ToolInstaller.Tool(name: "awg", check: .codeSignature(requirement: toolRequirement("awg"))),
        ToolInstaller.Tool(name: "amneziawg-go", check: .codeSignature(requirement: toolRequirement("amneziawg-go"))),
        ToolInstaller.Tool(name: "awg-quick", check: .sha256(ToolAnchors.awgQuickSHA256))
    ],
    source: { try ToolInstaller.bundledToolsDirectory() },
    binDirectory: systemBinDir,
    onEvent: { isError, message in HelperCommandLog.shared.recordMessage(message, isError: isError) }
)

private func toolRequirement(_ identifier: String) -> String {
    "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(applicationTeamIdentifier)\""
}

private enum ManagedAutoConnectInterface: String, Codable {
    case ethernet
    case wifi
    case both
}

private struct ManagedAutoConnectNetworkMatch: Codable, Equatable {
    var enabled: Bool = false
    var interface: ManagedAutoConnectInterface = .wifi
    var wifiSSIDs: [String] = []
    var ethernetSubnets: [String] = []

    private enum CodingKeys: String, CodingKey {
        case enabled
        case interface
        case wifiSSIDs
        case ethernetSubnets
    }

    init(enabled: Bool = false, interface: ManagedAutoConnectInterface = .wifi, wifiSSIDs: [String] = [], ethernetSubnets: [String] = []) {
        self.enabled = enabled
        self.interface = interface
        self.wifiSSIDs = wifiSSIDs
        self.ethernetSubnets = ethernetSubnets
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try container.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        interface = try container.decodeIfPresent(ManagedAutoConnectInterface.self, forKey: .interface) ?? .wifi
        wifiSSIDs = try container.decodeIfPresent([String].self, forKey: .wifiSSIDs) ?? []
        ethernetSubnets = try container.decodeIfPresent([String].self, forKey: .ethernetSubnets) ?? []
    }
}

/// Mirrors WireTunnels/Models/AutoConnectRule.swift — the helper only stores and
/// passes this through, it never interprets it, but the JSON shape must match
/// what the app encodes/decodes.
private struct ManagedAutoConnectRule: Codable, Equatable {
    var connect: ManagedAutoConnectNetworkMatch = ManagedAutoConnectNetworkMatch()
    var disconnect: ManagedAutoConnectNetworkMatch = ManagedAutoConnectNetworkMatch()

    init(
        connect: ManagedAutoConnectNetworkMatch = ManagedAutoConnectNetworkMatch(),
        disconnect: ManagedAutoConnectNetworkMatch = ManagedAutoConnectNetworkMatch()
    ) {
        self.connect = connect
        self.disconnect = disconnect
    }

    private enum CodingKeys: String, CodingKey {
        case connect
        case disconnect
        // Pre-existing flat shape, kept only to migrate records written by an older app/helper.
        case enabled
        case interface
        case action
        case wifiSSIDs
        case ethernetSubnets
    }

    private enum LegacyAction: String, Codable {
        case connect
        case disconnect
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)

        guard container.contains(.action) else {
            connect = try container.decodeIfPresent(ManagedAutoConnectNetworkMatch.self, forKey: .connect)
                ?? ManagedAutoConnectNetworkMatch()
            disconnect = try container.decodeIfPresent(ManagedAutoConnectNetworkMatch.self, forKey: .disconnect)
                ?? ManagedAutoConnectNetworkMatch()
            return
        }

        let legacyEnabled = try container.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        let legacyInterface = try container.decodeIfPresent(ManagedAutoConnectInterface.self, forKey: .interface) ?? .wifi
        let legacyAction = try container.decodeIfPresent(LegacyAction.self, forKey: .action) ?? .connect
        let legacySSIDs = try container.decodeIfPresent([String].self, forKey: .wifiSSIDs) ?? []
        let legacySubnets = try container.decodeIfPresent([String].self, forKey: .ethernetSubnets) ?? []
        let legacyMatch = ManagedAutoConnectNetworkMatch(
            enabled: legacyEnabled,
            interface: legacyInterface,
            wifiSSIDs: legacySSIDs,
            ethernetSubnets: legacySubnets
        )
        switch legacyAction {
        case .connect:
            connect = legacyMatch
            disconnect = ManagedAutoConnectNetworkMatch()
        case .disconnect:
            connect = ManagedAutoConnectNetworkMatch()
            disconnect = legacyMatch
        }
    }

    // CodingKeys carries legacy-only cases that don't map to stored properties,
    // which disables encode(to:) synthesis — so it's spelled out here instead.
    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(connect, forKey: .connect)
        try container.encode(disconnect, forKey: .disconnect)
    }
}

private struct SystemSettings: Codable, Equatable {
    var requireAdminToDisableLaunchAtLogin: Bool

    init(requireAdminToDisableLaunchAtLogin: Bool = false) {
        self.requireAdminToDisableLaunchAtLogin = requireAdminToDisableLaunchAtLogin
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        requireAdminToDisableLaunchAtLogin = try container.decodeIfPresent(Bool.self, forKey: .requireAdminToDisableLaunchAtLogin) ?? false
    }
}

private struct ManagedTunnelPolicy: Codable, Equatable {
    var usersCanConnect: Bool
    var usersCanDisconnect: Bool
    var killSwitchEnabled: Bool
    var splitDNSDomains: [String]

    private enum CodingKeys: String, CodingKey {
        case usersCanConnect
        case usersCanDisconnect
        case killSwitchEnabled
        case splitDNSDomains
    }

    init(usersCanConnect: Bool = true, usersCanDisconnect: Bool = true, killSwitchEnabled: Bool = false, splitDNSDomains: [String] = []) {
        self.usersCanConnect = usersCanConnect
        self.usersCanDisconnect = usersCanDisconnect
        self.killSwitchEnabled = killSwitchEnabled
        self.splitDNSDomains = splitDNSDomains
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        usersCanConnect = try container.decodeIfPresent(Bool.self, forKey: .usersCanConnect) ?? true
        usersCanDisconnect = try container.decodeIfPresent(Bool.self, forKey: .usersCanDisconnect) ?? true
        killSwitchEnabled = try container.decodeIfPresent(Bool.self, forKey: .killSwitchEnabled) ?? false
        splitDNSDomains = try container.decodeIfPresent([String].self, forKey: .splitDNSDomains) ?? []
    }
}

private struct SplitDNSEntry: Codable {
    let ownerId: String
    let domains: [String]
    let servers: [String]
}

private struct RouteEntry: Codable, Equatable {
    let cidr: String
    let gateway: String?
    let interfaceName: String?
    /// A default route that only sockets bound to `interfaceName` use (app-based split tunnel).
    var scoped: Bool? = nil
}

/// Tracks the routes currently installed per owner (the calling user's uid plus a
/// tunnel or hop-chain UUID) so `syncRoutes` can diff and issue precise add/delete calls. Deliberately
/// module-level rather than a `HelperSession` property — `HelperSession` is
/// recreated per XPC connection, but the app only ever holds one connection at a
/// time and may transparently reconnect after an error; this state must survive
/// that. On a helper crash/relaunch this in-memory state is lost, which can leave
/// stale routes in the kernel table until the owning tunnel's next disconnect
/// resyncs with an empty entry list — an accepted v1 limitation.
private final class RouteTrackingStore {
    static let shared = RouteTrackingStore()
    private let lock = NSLock()
    private var entriesByOwner: [String: [RouteEntry]] = [:]

    func previous(for ownerId: String) -> [RouteEntry] {
        lock.lock()
        defer { lock.unlock() }
        return entriesByOwner[ownerId] ?? []
    }

    func set(_ entries: [RouteEntry], for ownerId: String) {
        lock.lock()
        defer { lock.unlock() }
        if entries.isEmpty {
            entriesByOwner.removeValue(forKey: ownerId)
        } else {
            entriesByOwner[ownerId] = entries
        }
    }
}

private struct ManagedTunnelRecord: Codable, Equatable, Identifiable {
    let id: UUID
    var name: String
    var configPath: String
    var runtimeConfigPath: String?
    var interfaceName: String?
    var isActive: Bool
    var isFavorite: Bool
    var autostart: Bool
    var autoConnectRule: ManagedAutoConnectRule
    var address: [String]?
    var allowedIPs: [String]
    var dns: [String]
    var endpoint: String?
    var publicKey: String?
    var localPublicKey: String?
    var lastHandshake: Date?
    var rxBytes: Int64
    var txBytes: Int64
    var connectedAt: Date?
    var createdAt: Date
    var updatedAt: Date
    var scope: String
    var managedPolicy: ManagedTunnelPolicy?
    /// "wireguard" or "amneziawg", worked out from the root-owned config. Records written before
    /// the field existed have none and are filled in when listed.
    var engine: String?
}

private struct ManagedTunnelUserSession: Codable, Equatable {
    var uid: Int
    var username: String
    var connectedAt: Date
}

private struct SanitizedConfigMetadata {
    var address: [String]
    var allowedIPs: [String]
    var dns: [String]
    var endpoint: String?
    var publicKey: String?
    var localPublicKey: String?
    var usesAmneziaWG: Bool = false
}

private struct ClientUser {
    let uid: Int
    let username: String
}

// BEGIN ResolverStore
/// File-level split DNS handling for /etc/resolver, parameterised on directory and
/// ownership marker so it can be exercised against a temporary directory.
private enum ResolverStore {
    /// A file is ours only if it is a regular file (not a symlink) whose first line is `marker`.
    static func isOurs(_ path: String, marker: String) -> Bool {
        var info = stat()
        guard lstat(path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              let handle = FileHandle(forReadingAtPath: path) else { return false }
        defer { try? handle.close() }
        let head = handle.readData(ofLength: 256)
        return String(decoding: head, as: UTF8.self).hasPrefix(marker + "\n")
    }

    /// Makes `directory` contain exactly `desired` (domain -> nameservers) among the
    /// files owned by `marker`. Files owned by anyone else are never modified or
    /// removed; a desired domain they already cover is returned as a conflict.
    static func sync(
        desired: [String: [String]],
        directory: String,
        marker: String,
        fileManager: FileManager
    ) -> (conflicts: [String], failure: String?) {
        var conflicts: [String] = []
        if !desired.isEmpty {
            try? fileManager.createDirectory(
                atPath: directory, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o755]
            )
        }
        for (domain, servers) in desired {
            let path = "\(directory)/\(domain)"
            var info = stat()
            let exists = lstat(path, &info) == 0
            if exists, !isOurs(path, marker: marker) {
                conflicts.append(domain)
                continue
            }
            let body = ([marker] + servers.map { "nameserver \($0)" }).joined(separator: "\n") + "\n"
            do {
                try body.write(toFile: path, atomically: true, encoding: .utf8)
                try fileManager.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path)
            } catch {
                return (conflicts, "Unable to write resolver for \(domain): \(error.localizedDescription)")
            }
        }
        if let existing = try? fileManager.contentsOfDirectory(atPath: directory) {
            for name in existing where desired[name] == nil {
                let path = "\(directory)/\(name)"
                if isOurs(path, marker: marker) { try? fileManager.removeItem(atPath: path) }
            }
        }
        return (conflicts, nil)
    }
}
// END ResolverStore

/// Detects wg-quick root command hooks the way wg-quick itself parses a config, so no
/// line can be read as a hook by wg-quick but as something else here. wg-quick's
/// parse_options splits on "\n" only (bash `read` also silently drops NUL bytes),
/// strips everything from the first "#", takes the text before the first "=" — or the
/// whole line when there is none — as the key, trims [[:space:]] and matches
/// case-insensitively, anywhere in the line. All of this works on Unicode scalars, not
/// Characters: Swift folds "\r\n" and "=" + combining mark into single Characters that
/// bash sees as separate bytes. Control characters (other than tab, newline, and a CR
/// ending a CRLF line) are rejected outright because Swift and bash disagree on them.
/// Keep in sync with WireTunnels/Services/WireGuardConfigParser.swift.
private enum ConfigSafety {
    enum Violation: Equatable {
        case controlCharacter
        case hook(String)
    }

    static let hookDirectives: Set<String> = ["preup", "postup", "predown", "postdown"]

    static func firstViolation(in text: String) -> Violation? {
        let scalars = Array(text.unicodeScalars)
        for (index, scalar) in scalars.enumerated() {
            switch scalar.value {
            case 0x09, 0x0A:
                continue
            case 0x0D where index + 1 < scalars.count && scalars[index + 1] == "\n":
                continue
            case 0x00...0x1F, 0x7F...0x9F, 0x2028, 0x2029:
                return .controlCharacter
            default:
                continue
            }
        }
        for line in text.unicodeScalars.split(separator: "\n") {
            let stripped = line.prefix { $0 != "#" }
            let keyScalars = stripped.firstIndex(of: "=").map { stripped[..<$0] } ?? stripped
            let key = String(String.UnicodeScalarView(keyScalars))
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            if hookDirectives.contains(key) {
                return .hook(key)
            }
        }
        return nil
    }
}

private struct ValidatedClient {
    let user: ClientUser

    init(connection: NSXPCConnection) {
        // The uid comes from the connection's audit token, not a PID lookup: a PID can be
        // reused by another process between the message being sent and this check.
        user = Self.user(for: connection.effectiveUserIdentifier)
    }

    private static func user(for effectiveUID: uid_t) -> ClientUser {
        let uid = Int(effectiveUID)
        let username: String
        if let passwd = getpwuid(effectiveUID) {
            username = String(cString: passwd.pointee.pw_name)
        } else {
            username = "uid \(uid)"
        }
        return ClientUser(uid: uid, username: username)
    }
}

final class HelperTool: NSObject, NSXPCListenerDelegate {
    private let listener: NSXPCListener
    private var inventoryMonitor: InventoryInterfaceMonitor?

    override init() {
        listener = NSXPCListener(machServiceName: "com.fmdigitech.WireTunnels.helper")
        super.init()
        listener.delegate = self
    }

    func run() {
        // Retry persistent cleanup after a helper restart without delaying XPC.
        if FileManager.default.fileExists(atPath: DNSRecoveryService.systemDirectory.path),
           let executable = Bundle.main.executableURL {
            DispatchQueue.global(qos: .utility).async {
                _ = CommandRunner().run(executable: executable, arguments: ["--dns-recover"], timeout: 15, terminationGrace: 3)
            }
        }
        // launchd starts the helper at boot and whenever the app registers a new version, so
        // this keeps bin/ matching the tools shipped in this helper's own bundle.
        DispatchQueue.global(qos: .utility).async {
            // ToolInstaller logs the outcome itself.
            try? toolInstaller.ensureInstalled()
        }
        let bootstrap = HelperSession(clientUser: ClientUser(uid: 0, username: "root"))
        do { try bootstrap.restoreInventoryProtection() }
        catch { NSLog("Inventory protection could not be restored: %@", error.localizedDescription) }
        // Temporary IPv6 services died with the previous helper; republish them for running tunnels.
        bootstrap.reconcileIPv6Services()
        do {
            inventoryMonitor = try InventoryInterfaceMonitor {
                HelperSession.inventoryQueue.async {
                    do { try bootstrap.reconcileInventoryProtection() }
                    catch { NSLog("Inventory interface protection failed: %@", error.localizedDescription) }
                    // Also catches tunnels stopped outside the app and changed tunnel addresses.
                    bootstrap.reconcileIPv6Services()
                }
            }
            HelperSession.inventoryMonitoringAvailable = true
        } catch {
            // A running helper must not grant interface exceptions without a watcher.
            NSLog("Inventory interface monitoring unavailable: %@", error.localizedDescription)
        }
        listener.resume()
        RunLoop.main.run()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        // The system checks every incoming message's audit token against the app's signature.
        // Checking the client's PID instead could be raced: a process can queue messages and
        // then exec into the signed app.
        connection.setCodeSigningRequirement(clientCodeRequirement)
        let client = ValidatedClient(connection: connection)

        let session = HelperSession(clientUser: client.user)
        connection.exportedInterface = NSXPCInterface(with: WireguardHelperProtocol.self)
        connection.exportedObject = session
        connection.invalidationHandler = { _ = session }
        connection.resume()
        return true
    }
}

private final class HelperSession: NSObject, WireguardHelperProtocol {
    static let inventoryQueue = DispatchQueue(label: "com.fmdigitech.wiretunnels.inventory")
    static var inventoryMonitoringAvailable = false
    private let clientUser: ClientUser
    private let fileManager = FileManager.default

    private lazy var inventoryService = InventoryRoutingService(
        file: systemRoot.appendingPathComponent("inventory/policies.json"),
        run: { [unowned self] executable, arguments, input in
            let result = self.runCommand(executable: executable, arguments: arguments, standardInput: input)
            guard result.exitCode == 0 || (arguments == ["-e"] && result.stderr.contains("already enabled")) else {
                throw InventoryError.operation("Inventory networking command failed: \(executable.lastPathComponent)")
            }
            return result.stdout
        },
        resolve: { [unowned self] request in try self.inventoryInterface(request) },
        updatePeer: { [unowned self] interface, peer, prefixes in
            guard if_nametoindex(interface.name) == interface.index else { throw InventoryError.staleOperation }
            let wg = systemBinDir.appendingPathComponent("wg")
            let result = self.runCommand(executable: wg, arguments: ["addconf", interface.name, "/dev/stdin"],
                standardInput: "[Peer]\nPublicKey = \(peer)\nAllowedIPs = \(prefixes.joined(separator: ","))\n")
            guard result.exitCode == 0 else { throw InventoryError.operation("Unable to update WireGuard AllowedIPs") }
        },
        route: { add, prefix, interface in
            let socket = try InventoryRouteSocket()
            if add { try socket.add(prefix, interface: interface.name, expectedIndex: interface.index) }
            else { try socket.remove(prefix, interface: interface.name, expectedIndex: interface.index) }
        }
    )

    func restoreInventoryProtection() throws { try inventoryService.restoreProtection() }
    func reconcileInventoryProtection() throws { try inventoryService.reconcileInterfaces() }

    func updateInventoryRouting(request data: Data, reply: @escaping (Bool, String?) -> Void) {
        guard data.count <= 8 * 1024 * 1024 else { reply(false, "Inventory request is too large"); return }
        Self.inventoryQueue.async {
            do {
                let request = try JSONDecoder().decode(InventoryRoutingRequest.self, from: data)
                guard request.action != .apply || Self.inventoryMonitoringAvailable else {
                    throw InventoryError.operation("Inventory interface monitoring is unavailable; restart the helper before connecting")
                }
                // apply changes routes and AllowedIPs on the named tunnel, so it must be one the
                // caller may connect. Checked here rather than in inventoryInterface: that also
                // resolves every other user's policy whenever the guard is reinstalled.
                if request.action == .apply {
                    guard let config = self.validatedRuntimeConfig(named: request.configName, allowLegacy: false) else {
                        throw InventoryError.staleOperation
                    }
                    if let denial = self.runtimeAccessDenial(for: config, action: .connect) {
                        throw InventoryError.operation(denial)
                    }
                    // It edits the interface through wg and reads wg's runtime directory.
                    if let text = try? String(contentsOf: config, encoding: .utf8),
                       RuntimeEngine.engine(forConfig: text) == .amneziaWG {
                        throw InventoryError.operation("Inventory protection does not support AmneziaWG tunnels")
                    }
                }
                try self.inventoryService.perform(request, uid: uid_t(self.clientUser.uid))
                reply(true, nil)
            } catch { reply(false, error.localizedDescription) }
        }
    }

    private func inventoryInterface(_ request: InventoryRoutingRequest) throws -> InventoryLiveInterface {
        guard let config = validatedRuntimeConfig(named: request.configName, allowLegacy: false) else { throw InventoryError.staleOperation }
        let metadata = try sanitizedMetadata(from: Data(contentsOf: config))
        guard metadata.localPublicKey == request.localPublicKey, metadata.publicKey == request.peerPublicKey else {
            throw InventoryError.staleOperation
        }
        func transport(_ endpoint: String, interface: String) throws -> InventoryLiveInterface {
            guard let colon = endpoint.lastIndex(of: ":"),
                  let port = Int(endpoint[endpoint.index(after: colon)...]), (1...65535).contains(port) else {
                throw InventoryError.staleOperation
            }
            let host = String(endpoint[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            var hints = addrinfo(), result: UnsafeMutablePointer<addrinfo>?
            hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_DGRAM
            guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else { throw InventoryError.staleOperation }
            defer { freeaddrinfo(result) }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(first.pointee.ai_addr, first.pointee.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 else {
                throw InventoryError.staleOperation
            }
            let literal = String(cString: buffer)
            guard Self.isValidIPLiteral(literal) else { throw InventoryError.staleOperation }
            return InventoryLiveInterface(name: interface, endpointHost: literal, endpointPort: port)
        }
        let alias = URL(fileURLWithPath: "/var/run/wireguard").appendingPathComponent(
            config.deletingPathExtension().lastPathComponent + ".name")
        if !fileManager.fileExists(atPath: alias.path), let endpoint = metadata.endpoint {
            return try transport(endpoint, interface: "")
        }
        try validateRegularFile(alias, expectedSize: nil)
        try validateRootOwnedFile(alias)
        let interface = try String(contentsOf: alias, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidInterfaceName(interface) else { throw InventoryError.staleOperation }
        let wg = systemBinDir.appendingPathComponent("wg")
        let key = runCommand(executable: wg, arguments: ["show", interface, "public-key"])
        guard key.exitCode == 0, key.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == request.localPublicKey else {
            throw InventoryError.staleOperation
        }
        let endpoints = runCommand(executable: wg, arguments: ["show", interface, "endpoints"])
        guard endpoints.exitCode == 0,
              let line = endpoints.stdout.split(separator: "\n").first(where: { $0.hasPrefix(request.peerPublicKey + "\t") }),
              let endpoint = line.split(separator: "\t").last else { throw InventoryError.staleOperation }
        var live = try transport(String(endpoint), interface: interface)
        live.index = if_nametoindex(interface)
        guard live.index > 0 else { throw InventoryError.staleOperation }
        return live
    }

    init(clientUser: ClientUser) {
        self.clientUser = clientUser
    }

    func helperVersion(reply: @escaping (String) -> Void) {
        reply(helperVersionNumber)
    }

    func helperProtocolRevision(reply: @escaping (String) -> Void) {
        reply(helperProtocolRevisionValue)
    }

    func commandDiagnostics(reply: @escaping (Data?, String?) -> Void) {
        do { reply(try JSONEncoder().encode(HelperCommandLog.shared.snapshot()), nil) }
        catch { reply(nil, "Unable to encode helper diagnostics") }
    }

    /// Every XPC connection gets its own session and queue, while routes, DNS and alias files
    /// belong to the whole Mac. A retry after a timeout, or another user's app, must not run an
    /// up or down in the middle of this one.
    private static let tunnelLifecycleLock = NSLock()

    func startTunnel(named name: String, reply: @escaping (Bool, String?) -> Void) {
        Self.tunnelLifecycleLock.lock()
        defer { Self.tunnelLifecycleLock.unlock() }
        guard let configURL = validatedRuntimeConfig(named: name, allowLegacy: false) else {
            reply(false, "Invalid tunnel configuration name")
            return
        }
        if let denial = runtimeAccessDenial(for: configURL, action: .connect) {
            reply(false, denial)
            return
        }

        // The engine follows the config the helper validated and staged: no client picks which
        // root tool runs.
        let engine = RuntimeEngine.engine(forConfig: (try? String(contentsOf: configURL, encoding: .utf8)) ?? "")
        let alreadyRunning = (try? RuntimeConfigLocator.configPaths(
            inAll: RuntimeEngine.runtimeDirectories,
            resolveConfig: { self.validatedRuntimeConfig(named: $0, allowLegacy: true) }
        ))?.values.contains(configURL.path) == true

        let environment = wireGuardEnvironment(for: engine)
        guard recoverDNS().exitCode == 0 else {
            reply(false, "Unable to recover DNS from a previous tunnel operation")
            return
        }
        let result = runCommand(
            executable: systemBinDir.appendingPathComponent(engine.quickTool),
            arguments: ["up", configURL.path],
            environment: environment,
            timeout: 20
        )
        if result.exitCode == 0 || (result.stdout + result.stderr).contains("already exists as") {
            reconcileIPv6Services()
            reply(true, nil)
        } else {
            // Only roll back a connection this up attempt could have created.
            // Never stop an interface that was already running before the call.
            if !alreadyRunning {
                let alias = configURL.deletingPathExtension().lastPathComponent
                let marker = engine.runtimeDirectory.appendingPathComponent("\(alias).name")
                if fileManager.fileExists(atPath: marker.path) {
                    _ = runCommand(
                        executable: systemBinDir.appendingPathComponent(engine.quickTool),
                        arguments: ["down", configURL.path],
                        environment: environment,
                        timeout: 1
                    )
                }
            }
            // The startup group may have been killed while restoring DNS. A
            // fresh process releases only this attempt, even without an alias.
            let recovery = recoverDNS(token: alreadyRunning ? nil : environment["WIRETUNNELS_DNS_TOKEN"])
            reconcileIPv6Services()
            let message = result.stderr.isEmpty ? result.stdout : result.stderr
            reply(false, recovery.exitCode == 0 ? message : message + "; DNS cleanup remains pending and will be retried")
        }
    }

    func stopTunnel(named name: String, reply: @escaping (Bool, String?) -> Void) {
        Self.tunnelLifecycleLock.lock()
        defer { Self.tunnelLifecycleLock.unlock() }
        guard let configURL = validatedRuntimeConfig(named: name, allowLegacy: true) else {
            reply(false, "Invalid or missing tunnel configuration")
            return
        }
        if let denial = runtimeAccessDenial(for: configURL, action: .disconnect) {
            reply(false, denial)
            return
        }

        // A running tunnel is stopped by the engine that started it, found by the directory that
        // holds its alias; its config may have changed since.
        let engine = RuntimeEngine.engine(runningAlias: configURL.deletingPathExtension().lastPathComponent)
            ?? RuntimeEngine.engine(forConfig: (try? String(contentsOf: configURL, encoding: .utf8)) ?? "")
        let result = runCommand(
            executable: systemBinDir.appendingPathComponent(engine.quickTool),
            arguments: ["down", configURL.path],
            environment: wireGuardEnvironment(for: engine)
        )
        let recovery = recoverDNS()
        reconcileIPv6Services()
        if result.exitCode == 0 && recovery.exitCode == 0 {
            reply(true, nil)
        } else {
            let message = result.stderr.isEmpty ? result.stdout : result.stderr
            reply(false, recovery.exitCode == 0 ? message : "DNS cleanup remains pending and will be retried")
        }
    }

    /// One status dump for every engine that has tunnels up, in the shape the app reads, with
    /// every key already removed (see RuntimeStatusDump). wg always answers; awg is asked only
    /// when its runtime directory holds a socket, so a Mac without AmneziaWG tunnels never
    /// depends on awg. If it does hold one and awg cannot answer, the status is an error
    /// rather than a partial list that would hide a running tunnel.
    private func statusDump() -> (output: String?, error: String?) {
        let wg = runCommand(
            executable: systemBinDir.appendingPathComponent(RuntimeEngine.wireGuard.showTool),
            arguments: ["show", "all", "dump"]
        )
        guard wg.exitCode == 0 else {
            return (nil, wg.stderr.isEmpty ? "wg show failed" : wg.stderr)
        }
        var output = RuntimeStatusDump.redactedWireGuard(wg.stdout)
        // An unreadable directory counts as occupied: fail closed.
        if (try? RuntimeConfigLocator.hasUserspaceSockets(in: RuntimeEngine.amneziaWG.runtimeDirectory)) ?? true {
            let awg = runCommand(
                executable: systemBinDir.appendingPathComponent(RuntimeEngine.amneziaWG.showTool),
                arguments: ["show", "all", "dump"]
            )
            guard awg.exitCode == 0 else {
                return (nil, awg.stderr.isEmpty ? "awg show failed" : awg.stderr)
            }
            output += RuntimeStatusDump.redactedAmnezia(awg.stdout)
        }
        return (output, nil)
    }

    func runWgShow(reply: @escaping (String?, String?) -> Void) {
        let dump = statusDump()
        reply(dump.output, dump.error)
    }

    func runtimeStatusSnapshot(reply: @escaping (Data?, String?) -> Void) {
        do {
            let paths = try RuntimeConfigLocator.configPaths(
                inAll: RuntimeEngine.runtimeDirectories,
                resolveConfig: { self.validatedRuntimeConfig(named: $0, allowLegacy: true) }
            )
            struct Snapshot: Encodable {
                let output: String
                let configPaths: [String: String]
            }
            if (try? toolInstaller.ensureInstalled(["wg"])) == nil {
                // Allow quitting while the tools are unavailable. A surviving
                // userspace socket requires real status confirmation instead.
                guard try !RuntimeConfigLocator.hasUserspaceSockets(inAny: RuntimeEngine.runtimeDirectories) else {
                    reply(nil, "The WireGuard tools are unavailable, so existing tunnels can't be confirmed and stopped before quitting.")
                    return
                }
                reply(try JSONEncoder().encode(Snapshot(output: "", configPaths: [:])), nil)
                return
            }
            let dump = statusDump()
            guard let output = dump.output else {
                reply(nil, dump.error ?? "wg show failed")
                return
            }
            reply(try JSONEncoder().encode(Snapshot(output: output, configPaths: paths)), nil)
        } catch {
            reply(nil, "Unable to resolve active tunnel configurations: \(error.localizedDescription)")
        }
    }

    private static let resolverDirectory = "/etc/resolver"
    private static let resolverMarkerPrefix = "# Managed by WireTunnels"

    static func isValidResolverDomain(_ value: String) -> Bool {
        guard (1...253).contains(value.utf8.count),
              !value.hasPrefix("."), !value.hasSuffix("."), !value.hasPrefix("-"),
              !value.contains(".."),
              value.unicodeScalars.allSatisfy({
                CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-").contains($0)
              }) else { return false }
        return true
    }

    /// Makes /etc/resolver match `entries` exactly, for the files this app owns.
    /// Ownership is a marker line; resolver files written by anyone else are never
    /// modified or removed, and a domain they already cover is reported as a conflict.
    func syncSplitDNS(entries: Data, reply: @escaping (Bool, String?) -> Void) {
        let decoded: [SplitDNSEntry]
        do {
            decoded = try JSONDecoder().decode([SplitDNSEntry].self, from: entries)
        } catch {
            reply(false, "Invalid split DNS request")
            return
        }

        var desired: [String: [String]] = [:]
        for entry in decoded {
            guard (1...32).contains(entry.domains.count), (1...8).contains(entry.servers.count) else {
                reply(false, "Invalid split DNS entry")
                return
            }
            for domain in entry.domains {
                guard Self.isValidResolverDomain(domain) else {
                    reply(false, "Invalid split DNS domain: \(domain)")
                    return
                }
            }
            for server in entry.servers {
                guard Self.isValidIPLiteral(server) else {
                    reply(false, "Invalid split DNS server: \(server)")
                    return
                }
            }
            for domain in entry.domains where desired[domain] == nil {
                desired[domain] = entry.servers
            }
        }

        // Each user's app syncs its own view of the active tunnels, so ownership is per
        // uid: one user's sync must not delete another user's resolvers.
        let marker = "\(Self.resolverMarkerPrefix) (uid \(clientUser.uid))"
        let result = ResolverStore.sync(
            desired: desired, directory: Self.resolverDirectory, marker: marker, fileManager: fileManager
        )
        if let failure = result.failure {
            reply(false, failure)
            return
        }
        let conflicts = result.conflicts

        _ = runCommand(executable: URL(fileURLWithPath: "/usr/bin/dscacheutil"), arguments: ["-flushcache"])
        if conflicts.isEmpty {
            reply(true, nil)
        } else {
            reply(false, "Existing resolver configuration for \(conflicts.sorted().joined(separator: ", ")) was left untouched")
        }
    }

    private static let killSwitchAnchor = InventoryRoutingService.killSwitchAnchor
    private static let legacyKillSwitchAnchor = "com.fmdigitech.wiretunnels.killswitch"

    private static let killSwitchStore = KillSwitchStore(
        file: systemRoot.appendingPathComponent("kill-switch-state.json"))

    /// Replaces the caller's PF pass-through rules for the given tunnel
    /// interfaces/endpoints, keeping other users', in a single dedicated anchor. Never disables
    /// PF globally or touches any anchor but our own — PF is a shared system
    /// resource other software may also rely on.
    func syncKillSwitch(entries: Data, reply: @escaping (Bool, String?) -> Void) {
        let decoded: [KillSwitchEntry]
        do {
            decoded = try JSONDecoder().decode([KillSwitchEntry].self, from: entries)
        } catch {
            reply(false, "Invalid kill switch request")
            return
        }

        for entry in decoded {
            guard Self.isValidInterfaceName(entry.interfaceName) else {
                reply(false, "Invalid kill switch interface: \(entry.interfaceName)")
                return
            }
            guard Self.isValidIPLiteral(entry.endpointHost) else {
                reply(false, "Invalid kill switch endpoint")
                return
            }
            guard (1...65535).contains(entry.endpointPort) else {
                reply(false, "Invalid kill switch endpoint port")
                return
            }
        }

        do {
            try Self.killSwitchStore.update(decoded, uid: clientUser.uid) { try loadKillSwitchRules($0) }
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    /// `entries` are those of every user: an empty list means nobody has a kill switch on.
    private func loadKillSwitchRules(_ entries: [KillSwitchEntry]) throws {
        let pfctl = URL(fileURLWithPath: "/sbin/pfctl")

        guard !entries.isEmpty else {
            let result = runCommand(executable: pfctl, arguments: ["-a", Self.killSwitchAnchor, "-F", "all"])
            let legacy = runCommand(executable: pfctl, arguments: ["-a", Self.legacyKillSwitchAnchor, "-F", "all"])
            guard result.exitCode == 0 && legacy.exitCode == 0 else {
                throw HelperError.killSwitch("Unable to clear kill switch rules")
            }
            return
        }

        let loadResult = runCommand(
            executable: pfctl,
            arguments: ["-a", Self.killSwitchAnchor, "-f", "-"],
            standardInput: KillSwitchEntry.rules(for: entries)
        )
        guard loadResult.exitCode == 0 else {
            throw HelperError.killSwitch(commandError(loadResult, fallback: "Unable to load kill switch rules"))
        }

        // Idempotent enable — "pf already enabled" is not a failure, same
        // tolerance startTunnel already applies to wg-quick's "already exists as".
        let enableResult = runCommand(executable: pfctl, arguments: ["-e"])
        let alreadyEnabled = (enableResult.stdout + enableResult.stderr).contains("pf already enabled")
        guard enableResult.exitCode == 0 || alreadyEnabled else {
            throw HelperError.killSwitch(commandError(enableResult, fallback: "Unable to enable packet filter"))
        }

        // Replace the old anchor only after its replacement has loaded.
        let legacy = runCommand(executable: pfctl, arguments: ["-a", Self.legacyKillSwitchAnchor, "-F", "all"])
        guard legacy.exitCode == 0 else {
            throw HelperError.killSwitch(commandError(legacy, fallback: "Unable to clear legacy kill switch rules"))
        }
    }

    private static func isValidInterfaceName(_ value: String) -> Bool {
        guard value.hasPrefix("utun") else { return false }
        let suffix = value.dropFirst(4)
        guard !suffix.isEmpty, suffix.count <= 3 else { return false }
        return suffix.allSatisfy { $0.isNumber }
    }

    private static func isValidIPLiteral(_ value: String) -> Bool {
        var addr4 = in_addr()
        if value.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 { return true }
        var addr6 = in6_addr()
        if value.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 { return true }
        return false
    }

    private static func isValidCIDR(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        let address = String(parts[0])
        var addr4 = in_addr()
        if address.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            return (0...32).contains(prefix)
        }
        var addr6 = in6_addr()
        if address.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            return (0...128).contains(prefix)
        }
        return false
    }

    /// Broader than `isValidInterfaceName` — route entries can point at a physical
    /// gateway interface (en0, awdl0, ...) as well as a WireGuard utun, unlike the
    /// kill switch anchor which only ever arms utun interfaces.
    private static let routingInterfaceRegex = try? NSRegularExpression(pattern: "^[a-z]{2,8}[0-9]{1,3}$")

    private static func isValidRoutingInterfaceName(_ value: String) -> Bool {
        guard let routingInterfaceRegex else { return false }
        let range = NSRange(value.startIndex..<value.endIndex, in: value)
        return routingInterfaceRegex.firstMatch(in: value, range: range) != nil
    }

    /// Whether `cidr` denotes a single host (/32 for IPv4, /128 for IPv6) rather
    /// than a network range — determines `-host` vs `-net` for route(8).
    private static func isHostCIDR(_ value: String) -> Bool {
        let parts = value.split(separator: "/")
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        return parts[0].contains(":") ? prefix == 128 : prefix == 32
    }

    private static func routeArguments(for entry: RouteEntry) -> [String] {
        if entry.scoped == true, let interfaceName = entry.interfaceName {
            return AppSplit.scopedRouteArguments(cidr: entry.cidr, interface: interfaceName)
        }
        let parts = entry.cidr.split(separator: "/")
        let address = parts.first.map(String.init) ?? entry.cidr
        var args: [String]
        if isHostCIDR(entry.cidr) {
            args = ["-host", address]
        } else {
            args = ["-net", entry.cidr]
        }
        if let gateway = entry.gateway {
            args.append(gateway)
        } else if let interfaceName = entry.interfaceName {
            args.append(contentsOf: ["-interface", interfaceName])
        }
        return args
    }

    /// Loads (or, for an empty list, flushes) more-specific routes for `ownerId` —
    /// a tunnel UUID for split-tunnel exclusions, or a hop-chain UUID for the
    /// chain's host route. Diffs against what was previously installed for the same
    /// owner and issues precise `route add`/`route delete` calls, mirroring
    /// `syncKillSwitch`'s validate-then-resync shape but scoped per-owner rather
    /// than one shared anchor, since routes for different owners must not clobber
    /// each other.
    func syncRoutes(ownerId: String, entries: Data, reply: @escaping (Bool, String?) -> Void) {
        let decoded: [RouteEntry]
        do {
            decoded = try JSONDecoder().decode([RouteEntry].self, from: entries)
        } catch {
            reply(false, "Invalid route sync request")
            return
        }

        for entry in decoded {
            guard Self.isValidCIDR(entry.cidr) else {
                reply(false, "Invalid route CIDR: \(entry.cidr)")
                return
            }
            if entry.scoped == true {
                guard AppSplit.isScopedDefault(cidr: entry.cidr), entry.gateway == nil,
                      let interfaceName = entry.interfaceName, Self.isValidInterfaceName(interfaceName) else {
                    reply(false, "Invalid scoped route")
                    return
                }
                continue
            }
            switch (entry.gateway, entry.interfaceName) {
            case (let gateway?, nil):
                guard Self.isValidIPLiteral(gateway) else {
                    reply(false, "Invalid route gateway")
                    return
                }
            case (nil, let interfaceName?):
                guard Self.isValidRoutingInterfaceName(interfaceName) else {
                    reply(false, "Invalid route interface: \(interfaceName)")
                    return
                }
            default:
                reply(false, "Route entry must specify exactly one of gateway or interface")
                return
            }
        }

        guard let ownerUUID = UUID(uuidString: ownerId) else {
            reply(false, "Invalid route owner")
            return
        }
        // Scoped per user: owner IDs come from the caller, so without the uid one user's
        // sync could diff against, and delete, routes another user's app installed.
        let trackingKey = "\(clientUser.uid):\(ownerUUID.uuidString)"

        let route = URL(fileURLWithPath: "/sbin/route")
        let previous = RouteTrackingStore.shared.previous(for: trackingKey)
        let removed = previous.filter { !decoded.contains($0) }
        // Interface routes die with their interface, so a stale record must not hide a missing one.
        let added = decoded.filter { $0.interfaceName != nil || !previous.contains($0) }

        for entry in removed {
            let result = runCommand(executable: route, arguments: ["delete"] + Self.routeArguments(for: entry))
            let benign = AppSplit.isRouteAlreadyGone(output: result.stdout + result.stderr, onInterface: entry.interfaceName != nil)
            guard result.exitCode == 0 || benign else {
                reply(false, commandError(result, fallback: "Unable to remove route \(entry.cidr)"))
                return
            }
        }

        for entry in added {
            let result = runCommand(executable: route, arguments: ["add"] + Self.routeArguments(for: entry))
            let benign = (result.stdout + result.stderr).contains("File exists")
            guard result.exitCode == 0 || benign else {
                reply(false, commandError(result, fallback: "Unable to add route \(entry.cidr)"))
                return
            }
        }

        RouteTrackingStore.shared.set(decoded, for: trackingKey)
        reply(true, nil)
    }

    func generateKeyPair(reply: @escaping (String?, String?, String?) -> Void) {
        let wg = systemBinDir.appendingPathComponent("wg")
        let privateKeyResult = runCommand(executable: wg, arguments: ["genkey"])
        guard privateKeyResult.exitCode == 0 else {
            reply(nil, nil, commandError(privateKeyResult, fallback: "wg genkey failed"))
            return
        }

        let privateKey = privateKeyResult.stdout
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !privateKey.isEmpty else {
            reply(nil, nil, "wg genkey returned an empty private key")
            return
        }

        let publicKeyResult = runCommand(
            executable: wg,
            arguments: ["pubkey"],
            standardInput: privateKey + "\n"
        )
        guard publicKeyResult.exitCode == 0 else {
            reply(nil, nil, commandError(publicKeyResult, fallback: "wg pubkey failed"))
            return
        }

        let publicKey = publicKeyResult.stdout
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !publicKey.isEmpty else {
            reply(nil, nil, "wg pubkey returned an empty public key")
            return
        }

        reply(privateKey, publicKey, nil)
    }

    func stageConfig(named name: String, contents: Data, reply: @escaping (Bool, String?) -> Void) {
        guard let safeName = validatedConfigName(name), contents.count <= maximumConfigSize else {
            reply(false, "Invalid tunnel configuration")
            return
        }

        do {
            try validateConfigContents(contents)
            try createDirectory(runtimeConfigDir, permissions: 0o700)
            let destination = runtimeConfigDir.appendingPathComponent(safeName, isDirectory: false)
            if !callerIsAdministrator {
                // A personal config must not replace a shared tunnel's runtime config, or
                // another user's personal one.
                if try managedRecord(forRuntimeFileName: safeName) != nil {
                    throw HelperError.accessDenied("A shared tunnel already uses this name")
                }
                if let owner = runtimeConfigOwner(destination), owner != 0, owner != clientUser.uid {
                    throw HelperError.accessDenied("Another user's tunnel already uses this name")
                }
            }
            let temporary = runtimeConfigDir.appendingPathComponent(".\(UUID().uuidString).tmp")
            try contents.write(to: temporary, options: [.atomic])
            // Owned by the staging user (the directory itself stays root-only 0700) so
            // start/stop can tell whose personal tunnel this is.
            try fileManager.setAttributes([
                .posixPermissions: 0o600,
                .ownerAccountID: clientUser.uid,
                .groupOwnerAccountID: 0
            ], ofItemAtPath: temporary.path)
            if fileManager.fileExists(atPath: destination.path) {
                _ = try fileManager.replaceItemAt(destination, withItemAt: temporary)
            } else {
                try fileManager.moveItem(at: temporary, to: destination)
            }
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func listManagedTunnels(reply: @escaping (Data?, String?) -> Void) {
        do {
            try ensureManagedStore()
            var records = try loadManagedRecords()
            // Records saved before the client key was tracked: derive it from the root-owned config.
            var backfilled = false
            for index in records.indices where records[index].localPublicKey == nil {
                let url = URL(fileURLWithPath: records[index].configPath)
                if (try? validateManagedConfigFile(url)) != nil,
                   let contents = try? Data(contentsOf: url),
                   let key = try? sanitizedMetadata(from: contents).localPublicKey {
                    records[index].localPublicKey = key
                    backfilled = true
                }
            }
            for index in records.indices where records[index].engine == nil {
                let url = URL(fileURLWithPath: records[index].configPath)
                if (try? validateManagedConfigFile(url)) != nil,
                   let text = try? String(contentsOf: url, encoding: .utf8) {
                    records[index].engine = RuntimeEngine.engine(forConfig: text) == .amneziaWG ? "amneziawg" : "wireguard"
                    backfilled = true
                }
            }
            if backfilled { try? saveManagedRecords(records) }
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            reply(try encoder.encode(records), nil)
        } catch {
            reply(nil, error.localizedDescription)
        }
    }

    func readManagedConfig(id: String, authorization: Data, reply: @escaping (Data?, String?) -> Void) {
        do {
            try validateAdminAuthorization(authorization)
            try ensureManagedStore()
            guard let uuid = UUID(uuidString: id),
                  let record = try loadManagedRecords().first(where: { $0.id == uuid }) else {
                throw HelperError.managedTunnelNotFound
            }
            let url = URL(fileURLWithPath: record.configPath)
            try validateManagedConfigFile(url)
            let contents = try Data(contentsOf: url, options: .mappedIfSafe)
            guard contents.count <= maximumConfigSize else { throw HelperError.invalidConfig }
            reply(contents, nil)
        } catch {
            reply(nil, error.localizedDescription)
        }
    }

    func installManagedTunnel(
        named name: String,
        contents: Data,
        authorization: Data,
        reply: @escaping (Bool, String?) -> Void
    ) {
        do {
            try validateAdminAuthorization(authorization)
            guard contents.count <= maximumConfigSize else { throw HelperError.invalidConfig }
            try validateConfigContents(contents)
            let displayName = ConfigName.displayName(name)
            guard !displayName.isEmpty,
                  !displayName.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
                throw HelperError.invalidConfigName
            }
            guard let safeName = validatedConfigName("\(ConfigName.fileBaseName(displayName)).conf") else {
                throw HelperError.invalidConfigName
            }
            try ensureManagedStore()

            var records = try loadManagedRecords()
            guard !records.contains(where: { URL(fileURLWithPath: $0.configPath).lastPathComponent == safeName }) else {
                throw HelperError.managedTunnelExists
            }

            let configURL = managedConfigDir.appendingPathComponent(safeName, isDirectory: false)
            guard !fileManager.fileExists(atPath: configURL.path) else {
                throw HelperError.managedTunnelExists
            }
            try writeManagedConfig(contents, to: configURL)
            let metadata = try sanitizedMetadata(from: contents)
            let now = Date()
            records.append(ManagedTunnelRecord(
                id: UUID(),
                name: displayName,
                configPath: configURL.path,
                runtimeConfigPath: nil,
                interfaceName: nil,
                isActive: false,
                isFavorite: false,
                autostart: false,
                autoConnectRule: ManagedAutoConnectRule(),
                address: metadata.address,
                allowedIPs: metadata.allowedIPs,
                dns: metadata.dns,
                endpoint: metadata.endpoint,
                publicKey: metadata.publicKey,
                localPublicKey: metadata.localPublicKey,
                lastHandshake: nil,
                rxBytes: 0,
                txBytes: 0,
                connectedAt: nil,
                createdAt: now,
                updatedAt: now,
                scope: "managed",
                managedPolicy: ManagedTunnelPolicy(),
                engine: metadata.usesAmneziaWG ? "amneziawg" : "wireguard"
            ))
            try saveManagedRecords(records)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func updateManagedTunnel(
        id: String,
        name: String,
        contents: Data?,
        policy: Data,
        autoConnectRule: Data,
        authorization: Data,
        reply: @escaping (Bool, String?) -> Void
    ) {
        do {
            try validateAdminAuthorization(authorization)
            try ensureManagedStore()
            var records = try loadManagedRecords()
            guard let uuid = UUID(uuidString: id),
                  let index = records.firstIndex(where: { $0.id == uuid }) else {
                throw HelperError.managedTunnelNotFound
            }
            let decoder = JSONDecoder()
            let decodedPolicy = try decoder.decode(ManagedTunnelPolicy.self, from: policy)
            let decodedRule = try decoder.decode(ManagedAutoConnectRule.self, from: autoConnectRule)
            guard decodedPolicy.splitDNSDomains.count <= 32,
                  decodedPolicy.splitDNSDomains.allSatisfy({ Self.isValidResolverDomain($0) }) else {
                throw HelperError.invalidConfig
            }
            let displayName = ConfigName.displayName(name)
            guard !displayName.isEmpty,
                  !displayName.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
                throw HelperError.invalidConfigName
            }
            guard let safeName = validatedConfigName("\(ConfigName.fileBaseName(displayName)).conf") else {
                throw HelperError.invalidConfigName
            }

            let oldConfigURL = URL(fileURLWithPath: records[index].configPath)
            let newConfigURL = managedConfigDir.appendingPathComponent(safeName, isDirectory: false)
            guard !records.contains(where: { $0.id != records[index].id && $0.configPath == newConfigURL.path }) else {
                throw HelperError.managedTunnelExists
            }
            let metadata: SanitizedConfigMetadata?
            if let contents {
                guard contents.count <= maximumConfigSize else { throw HelperError.invalidConfig }
                try validateConfigContents(contents)
                metadata = try sanitizedMetadata(from: contents)
                try writeManagedConfig(contents, to: newConfigURL)
            } else {
                try validateManagedConfigFile(oldConfigURL)
                metadata = nil
                if oldConfigURL.path != newConfigURL.path {
                    guard !fileManager.fileExists(atPath: newConfigURL.path) else {
                        throw HelperError.managedTunnelExists
                    }
                    try fileManager.moveItem(at: oldConfigURL, to: newConfigURL)
                    try fileManager.setAttributes([
                        .posixPermissions: 0o600,
                        .ownerAccountID: 0,
                        .groupOwnerAccountID: 0
                    ], ofItemAtPath: newConfigURL.path)
                }
            }
            if oldConfigURL.path != newConfigURL.path, fileManager.fileExists(atPath: oldConfigURL.path) {
                try? fileManager.removeItem(at: oldConfigURL)
            }

            records[index].name = displayName
            records[index].configPath = newConfigURL.path
            records[index].autoConnectRule = decodedRule
            records[index].managedPolicy = decodedPolicy
            if let metadata {
                records[index].address = metadata.address
                records[index].allowedIPs = metadata.allowedIPs
                records[index].dns = metadata.dns
                records[index].endpoint = metadata.endpoint
                records[index].publicKey = metadata.publicKey
                records[index].localPublicKey = metadata.localPublicKey
                records[index].engine = metadata.usesAmneziaWG ? "amneziawg" : "wireguard"
            }
            records[index].updatedAt = Date()
            try saveManagedRecords(records)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func deleteManagedTunnel(id: String, authorization: Data, reply: @escaping (Bool, String?) -> Void) {
        do {
            try validateAdminAuthorization(authorization)
            try ensureManagedStore()
            var records = try loadManagedRecords()
            guard let uuid = UUID(uuidString: id),
                  let record = records.first(where: { $0.id == uuid }) else {
                throw HelperError.managedTunnelNotFound
            }
            records.removeAll { $0.id == uuid }
            let configURL = URL(fileURLWithPath: record.configPath)
            if fileManager.fileExists(atPath: configURL.path) {
                try validateManagedConfigFile(configURL)
                try fileManager.removeItem(at: configURL)
            }
            var connectedUsers = try loadManagedConnectedUsers()
            connectedUsers.removeValue(forKey: id)
            try saveManagedConnectedUsers(connectedUsers)
            try saveManagedRecords(records)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func getSystemSettings(reply: @escaping (Data?, String?) -> Void) {
        do {
            try ensureManagedStore()
            reply(try JSONEncoder().encode(try loadSystemSettings()), nil)
        } catch {
            reply(nil, error.localizedDescription)
        }
    }

    func setSystemSettings(settings: Data, authorization: Data, reply: @escaping (Bool, String?) -> Void) {
        do {
            try validateAdminAuthorization(authorization)
            try ensureManagedStore()
            let decoded = try JSONDecoder().decode(SystemSettings.self, from: settings)
            try saveSystemSettings(decoded)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func stageManagedConfig(id: String, reply: @escaping (String?, String?) -> Void) {
        do {
            try ensureManagedStore()
            let records = try loadManagedRecords()
            guard let uuid = UUID(uuidString: id),
                  let record = records.first(where: { $0.id == uuid }) else {
                throw HelperError.managedTunnelNotFound
            }
            if !(record.managedPolicy?.usersCanConnect ?? true), !callerIsAdministrator {
                throw HelperError.accessDenied("Users are not allowed to connect this shared tunnel")
            }
            let source = URL(fileURLWithPath: record.configPath)
            try validateManagedConfigFile(source)
            var contents = try Data(contentsOf: source, options: .mappedIfSafe)
            try validateConfigContents(contents)
            if !(record.managedPolicy?.splitDNSDomains.isEmpty ?? true) {
                contents = ConfigName.strippingDNS(from: contents)
            }
            try createDirectory(runtimeConfigDir, permissions: 0o700)
            let destination = runtimeConfigDir.appendingPathComponent(source.lastPathComponent, isDirectory: false)
            try writeRuntimeConfig(contents, to: destination)
            reply(destination.path, nil)
        } catch {
            reply(nil, error.localizedDescription)
        }
    }

    func markManagedTunnelConnected(id: String, reply: @escaping (Bool, String?) -> Void) {
        do {
            try ensureManagedStore()
            let records = try loadManagedRecords()
            guard UUID(uuidString: id) != nil,
                  records.contains(where: { $0.id.uuidString == id }) else {
                throw HelperError.managedTunnelNotFound
            }
            var connectedUsers = try loadManagedConnectedUsers()
            var sessions = connectedUsers[id, default: []]
            sessions.removeAll { $0.uid == clientUser.uid }
            sessions.append(ManagedTunnelUserSession(
                uid: clientUser.uid,
                username: clientUser.username,
                connectedAt: Date()
            ))
            connectedUsers[id] = sessions.sorted { $0.username.localizedCaseInsensitiveCompare($1.username) == .orderedAscending }
            try saveManagedConnectedUsers(connectedUsers)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func markManagedTunnelDisconnected(id: String, reply: @escaping (Bool, String?) -> Void) {
        do {
            try ensureManagedStore()
            guard UUID(uuidString: id) != nil else {
                throw HelperError.managedTunnelNotFound
            }
            var connectedUsers = try loadManagedConnectedUsers()
            var sessions = connectedUsers[id, default: []]
            sessions.removeAll { $0.uid == clientUser.uid }
            if sessions.isEmpty {
                connectedUsers.removeValue(forKey: id)
            } else {
                connectedUsers[id] = sessions
            }
            try saveManagedConnectedUsers(connectedUsers)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func listManagedTunnelUsers(id: String, authorization: Data, reply: @escaping (Data?, String?) -> Void) {
        do {
            try validateAdminAuthorization(authorization)
            try ensureManagedStore()
            let records = try loadManagedRecords()
            guard UUID(uuidString: id) != nil,
                  records.contains(where: { $0.id.uuidString == id }) else {
                throw HelperError.managedTunnelNotFound
            }
            let sessions = try loadManagedConnectedUsers()[id, default: []]
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            reply(try encoder.encode(sessions), nil)
        } catch {
            reply(nil, error.localizedDescription)
        }
    }

    /// Reports whether the installed tools verify, reinstalling them from the helper's own
    /// bundle first when they don't. The caller supplies nothing, so this can only ever
    /// install the genuine tools.
    func toolStatus(reply: @escaping (Bool, String?) -> Void) {
        do {
            try toolInstaller.ensureInstalled()
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    private func ensureManagedStore() throws {
        try createDirectory(systemRoot, permissions: 0o755)
        try createDirectory(managedRoot, permissions: 0o755)
        try createDirectory(managedConfigDir, permissions: 0o700)
        try createDirectory(managedMetadataDir, permissions: 0o755)
        if fileManager.fileExists(atPath: managedMetadataFile.path) {
            try validateRegularFile(managedMetadataFile, expectedSize: nil)
            try validateRootOwnedFile(managedMetadataFile)
        }
        if fileManager.fileExists(atPath: managedConnectedUsersFile.path) {
            try validateRegularFile(managedConnectedUsersFile, expectedSize: nil)
            try validateRootOwnedFile(managedConnectedUsersFile)
        }
        if fileManager.fileExists(atPath: systemSettingsFile.path) {
            try validateRegularFile(systemSettingsFile, expectedSize: nil)
            try validateRootOwnedFile(systemSettingsFile)
        }
    }

    private func loadManagedRecords() throws -> [ManagedTunnelRecord] {
        guard fileManager.fileExists(atPath: managedMetadataFile.path) else { return [] }
        try validateRegularFile(managedMetadataFile, expectedSize: nil)
        try validateRootOwnedFile(managedMetadataFile)
        let data = try Data(contentsOf: managedMetadataFile, options: .mappedIfSafe)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode([ManagedTunnelRecord].self, from: data)
    }

    private func loadSystemSettings() throws -> SystemSettings {
        guard fileManager.fileExists(atPath: systemSettingsFile.path) else { return SystemSettings() }
        try validateRegularFile(systemSettingsFile, expectedSize: nil)
        try validateRootOwnedFile(systemSettingsFile)
        let data = try Data(contentsOf: systemSettingsFile, options: .mappedIfSafe)
        return try JSONDecoder().decode(SystemSettings.self, from: data)
    }

    private func saveSystemSettings(_ settings: SystemSettings) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(settings)
        let temporary = managedMetadataDir.appendingPathComponent(".settings-\(UUID().uuidString).tmp")
        try data.write(to: temporary, options: [.atomic])
        try fileManager.setAttributes([
            .posixPermissions: 0o644,
            .ownerAccountID: 0,
            .groupOwnerAccountID: 0
        ], ofItemAtPath: temporary.path)
        if fileManager.fileExists(atPath: systemSettingsFile.path) {
            _ = try fileManager.replaceItemAt(systemSettingsFile, withItemAt: temporary)
        } else {
            try fileManager.moveItem(at: temporary, to: systemSettingsFile)
        }
    }

    private func saveManagedRecords(_ records: [ManagedTunnelRecord]) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(records)
        let temporary = managedMetadataDir.appendingPathComponent(".tunnels-\(UUID().uuidString).tmp")
        try data.write(to: temporary, options: [.atomic])
        try fileManager.setAttributes([
            .posixPermissions: 0o644,
            .ownerAccountID: 0,
            .groupOwnerAccountID: 0
        ], ofItemAtPath: temporary.path)
        if fileManager.fileExists(atPath: managedMetadataFile.path) {
            _ = try fileManager.replaceItemAt(managedMetadataFile, withItemAt: temporary)
        } else {
            try fileManager.moveItem(at: temporary, to: managedMetadataFile)
        }
    }

    private func loadManagedConnectedUsers() throws -> [String: [ManagedTunnelUserSession]] {
        guard fileManager.fileExists(atPath: managedConnectedUsersFile.path) else { return [:] }
        try validateRegularFile(managedConnectedUsersFile, expectedSize: nil)
        try validateRootOwnedFile(managedConnectedUsersFile)
        let data = try Data(contentsOf: managedConnectedUsersFile, options: .mappedIfSafe)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode([String: [ManagedTunnelUserSession]].self, from: data)
    }

    private func saveManagedConnectedUsers(_ connectedUsers: [String: [ManagedTunnelUserSession]]) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(connectedUsers)
        let temporary = managedMetadataDir.appendingPathComponent(".connected-users-\(UUID().uuidString).tmp")
        try data.write(to: temporary, options: [.atomic])
        try fileManager.setAttributes([
            .posixPermissions: 0o600,
            .ownerAccountID: 0,
            .groupOwnerAccountID: 0
        ], ofItemAtPath: temporary.path)
        if fileManager.fileExists(atPath: managedConnectedUsersFile.path) {
            _ = try fileManager.replaceItemAt(managedConnectedUsersFile, withItemAt: temporary)
        } else {
            try fileManager.moveItem(at: temporary, to: managedConnectedUsersFile)
        }
    }

    private func writeManagedConfig(_ contents: Data, to destination: URL) throws {
        try validateConfigContents(contents)
        let temporary = managedConfigDir.appendingPathComponent(".\(UUID().uuidString).tmp")
        try contents.write(to: temporary, options: [.atomic])
        try fileManager.setAttributes([
            .posixPermissions: 0o600,
            .ownerAccountID: 0,
            .groupOwnerAccountID: 0
        ], ofItemAtPath: temporary.path)
        if fileManager.fileExists(atPath: destination.path) {
            _ = try fileManager.replaceItemAt(destination, withItemAt: temporary)
        } else {
            try fileManager.moveItem(at: temporary, to: destination)
        }
    }

    private func writeRuntimeConfig(_ contents: Data, to destination: URL) throws {
        let temporary = runtimeConfigDir.appendingPathComponent(".\(UUID().uuidString).tmp")
        try contents.write(to: temporary, options: [.atomic])
        try fileManager.setAttributes([
            .posixPermissions: 0o600,
            .ownerAccountID: 0,
            .groupOwnerAccountID: 0
        ], ofItemAtPath: temporary.path)
        if fileManager.fileExists(atPath: destination.path) {
            _ = try fileManager.replaceItemAt(destination, withItemAt: temporary)
        } else {
            try fileManager.moveItem(at: temporary, to: destination)
        }
    }

    private enum RuntimeAction {
        case connect
        case disconnect
    }

    /// The managed-tunnel access policy and personal-tunnel ownership used to be enforced
    /// only by the app. Enforced here, they also hold for any caller that gets past client
    /// validation. Returns an error message, or nil if the caller may proceed.
    private func runtimeAccessDenial(for configURL: URL, action: RuntimeAction) -> String? {
        guard !callerIsAdministrator else { return nil }
        guard configURL.deletingLastPathComponent().standardizedFileURL.path
                == runtimeConfigDir.standardizedFileURL.path else {
            return nil // legacy runtime directories predate ownership tracking
        }
        let record: ManagedTunnelRecord?
        do {
            record = try managedRecord(forRuntimeFileName: configURL.lastPathComponent)
        } catch {
            return "Unable to read shared tunnel policy: \(error.localizedDescription)"
        }
        if let record {
            let policy = record.managedPolicy ?? ManagedTunnelPolicy()
            switch action {
            case .connect where !policy.usersCanConnect:
                return "Users are not allowed to connect this shared tunnel"
            case .disconnect where !policy.usersCanDisconnect:
                return "Users are not allowed to disconnect this shared tunnel"
            default:
                return nil
            }
        }
        // Root-owned personal configs were staged before ownership was tracked.
        if let owner = runtimeConfigOwner(configURL), owner != 0, owner != clientUser.uid {
            return "This tunnel belongs to another user"
        }
        return nil
    }

    private func managedRecord(forRuntimeFileName name: String) throws -> ManagedTunnelRecord? {
        try loadManagedRecords().first { URL(fileURLWithPath: $0.configPath).lastPathComponent == name }
    }

    private func runtimeConfigOwner(_ url: URL) -> Int? {
        var info = stat()
        guard lstat(url.path, &info) == 0 else { return nil }
        return Int(info.st_uid)
    }

    private var callerIsAdministrator: Bool {
        guard clientUser.uid != 0 else { return true }
        guard let group = getgrnam("admin") else { return false }
        var userUUID = UUID().uuid
        var groupUUID = UUID().uuid
        var isMember: Int32 = 0
        let resolved = withUnsafeMutableBytes(of: &userUUID) { user in
            withUnsafeMutableBytes(of: &groupUUID) { group_ in
                mbr_uid_to_uuid(uid_t(clientUser.uid), user.baseAddress!.assumingMemoryBound(to: UInt8.self)) == 0
                    && mbr_gid_to_uuid(group.pointee.gr_gid, group_.baseAddress!.assumingMemoryBound(to: UInt8.self)) == 0
                    && mbr_check_membership(
                        user.baseAddress!.assumingMemoryBound(to: UInt8.self),
                        group_.baseAddress!.assumingMemoryBound(to: UInt8.self),
                        &isMember
                    ) == 0
            }
        }
        return resolved && isMember == 1
    }

    private func validateManagedConfigFile(_ url: URL) throws {
        guard url.standardizedFileURL.path.hasPrefix(managedConfigDir.standardizedFileURL.path + "/"),
              validatedConfigName(url.lastPathComponent) != nil else {
            throw HelperError.invalidConfigName
        }
        try validateRegularFile(url, expectedSize: nil)
        try validateRootOwnedFile(url)
    }

    private func validateAdminAuthorization(_ authorization: Data) throws {
        guard authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
            throw HelperError.authorizationRequired
        }
        var externalForm = AuthorizationExternalForm()
        _ = withUnsafeMutableBytes(of: &externalForm) { buffer in
            authorization.copyBytes(to: buffer)
        }
        var authRef: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&externalForm, &authRef) == errAuthorizationSuccess,
              let authRef else {
            throw HelperError.authorizationRequired
        }
        try "system.privilege.admin".withCString { rightName in
            var item = AuthorizationItem(
                name: rightName,
                valueLength: 0,
                value: nil,
                flags: 0
            )
            try withUnsafeMutablePointer(to: &item) { itemPointer in
                var rights = AuthorizationRights(count: 1, items: itemPointer)
                guard AuthorizationCopyRights(authRef, &rights, nil, AuthorizationFlags(), nil) == errAuthorizationSuccess else {
                    throw HelperError.authorizationRequired
                }
            }
        }
    }

    private func sanitizedMetadata(from contents: Data) throws -> SanitizedConfigMetadata {
        guard let text = String(data: contents, encoding: .utf8) else {
            throw HelperError.invalidConfig
        }
        var section = ""
        var peerCount = 0
        var address: [String] = []
        var allowedIPs: [String] = []
        var dns: [String] = []
        var endpoint: String?
        var publicKey: String?
        var localPublicKey: String?

        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("[") {
                section = line.lowercased()
                if section == "[peer]" { peerCount += 1 }
                continue
            }
            let parts = line.components(separatedBy: "=")
            guard parts.count >= 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
            let value = parts[1...].joined(separator: "=").trimmingCharacters(in: .whitespaces)
            if section == "[interface]" {
                switch key {
                case "address": address = ConfigName.nonEmptyList(value)
                case "dns": dns = ConfigName.nonEmptyList(value)
                case "privatekey": localPublicKey = ConfigName.publicKey(fromPrivateKey: value)
                default: break
                }
            } else if section == "[peer]" && peerCount == 1 {
                switch key {
                case "publickey": publicKey = value.isEmpty ? nil : value
                case "endpoint": endpoint = value.isEmpty ? nil : value
                case "allowedips": allowedIPs = ConfigName.nonEmptyList(value)
                default: break
                }
            }
        }

        guard !address.isEmpty, !allowedIPs.isEmpty, publicKey != nil else {
            throw HelperError.invalidConfig
        }
        return SanitizedConfigMetadata(
            address: address,
            allowedIPs: allowedIPs,
            dns: dns,
            endpoint: endpoint,
            publicKey: publicKey,
            localPublicKey: localPublicKey,
            usesAmneziaWG: RuntimeEngine.engine(forConfig: text) == .amneziaWG
        )
    }

    private func validatedConfigName(_ name: String) -> String? {
        let interfaceName = String(name.dropLast(".conf".count))
        guard !name.isEmpty,
              name.hasSuffix(".conf"),
              !interfaceName.isEmpty,
              interfaceName.utf8.count <= 15,
              interfaceName.unicodeScalars.allSatisfy({
                CharacterSet(
                    charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_=+.-"
                ).contains($0)
              }),
              name == URL(fileURLWithPath: name).lastPathComponent,
              !name.contains(".."),
              !name.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
            return nil
        }
        return name
    }

    private func validateConfigContents(_ contents: Data) throws {
        guard let text = String(data: contents, encoding: .utf8) else {
            throw HelperError.invalidConfig
        }
        switch ConfigSafety.firstViolation(in: text) {
        case .controlCharacter?: throw HelperError.controlCharacter
        case .hook(let key)?: throw HelperError.privilegedHook(key)
        case nil: break
        }
    }

    private func validatedRuntimeConfig(named name: String, allowLegacy: Bool) -> URL? {
        guard let safeName = validatedConfigName(name) else { return nil }
        let candidates = allowLegacy
            ? [runtimeConfigDir] + legacyRuntimeConfigDirs
            : [runtimeConfigDir]

        for directory in candidates {
            let url = directory.appendingPathComponent(safeName, isDirectory: false)
            guard fileManager.fileExists(atPath: url.path) else { continue }
            if (try? validateRegularFile(url, expectedSize: nil)) != nil,
               let contents = try? Data(contentsOf: url, options: .mappedIfSafe),
               (try? validateConfigContents(contents)) != nil {
                return url
            }
        }
        return nil
    }

    private func validateRegularFile(_ url: URL, expectedSize: Int64?) throws {
        let values = try url.resourceValues(forKeys: [
            .isRegularFileKey,
            .isSymbolicLinkKey,
            .fileSizeKey
        ])
        guard values.isRegularFile == true, values.isSymbolicLink != true else {
            throw HelperError.invalidFile(url.lastPathComponent)
        }
        if let expectedSize, Int64(values.fileSize ?? -1) != expectedSize {
            throw HelperError.invalidFile(url.lastPathComponent)
        }
    }

    private func validateRootOwnedFile(_ url: URL) throws {
        let attributes = try fileManager.attributesOfItem(atPath: url.path)
        guard (attributes[.ownerAccountID] as? NSNumber)?.intValue == 0,
              let permissions = attributes[.posixPermissions] as? NSNumber,
              permissions.intValue & 0o022 == 0 else {
            throw HelperError.invalidInstalledWg
        }
    }

    private func createDirectory(_ url: URL, permissions: NSNumber) throws {
        try fileManager.createDirectory(at: url, withIntermediateDirectories: true)
        try fileManager.setAttributes([
            .posixPermissions: permissions,
            .ownerAccountID: 0,
            .groupOwnerAccountID: 0
        ], ofItemAtPath: url.path)
    }

    /// Publishes macOS IPv6 service state for running full IPv6 tunnels and drops it for the rest.
    func reconcileIPv6Services() {
        guard let paths = try? RuntimeConfigLocator.configPaths(
            inAll: RuntimeEngine.runtimeDirectories,
            resolveConfig: { self.validatedRuntimeConfig(named: $0, allowLegacy: true) }
        ) else { return }
        IPv6ServiceRegistrar.shared.reconcile(configPaths: paths)
    }

    private func recoverDNS(token: String? = nil) -> (stdout: String, stderr: String, exitCode: Int32) {
        guard let executable = Bundle.main.executableURL else { return ("", "DNS recovery helper is unavailable", -1) }
        return runCommand(executable: executable,
                          arguments: token.map { ["--dns-release", $0] } ?? ["--dns-recover"], timeout: 15)
    }

    /// Sets DNS servers for the active network profile on the primary network service. Administrators
    /// only: it changes DNS for the whole Mac, and a password prompt cannot fit a network change.
    func applyProfileDNS(servers: Data, reply: @escaping (Bool, String?) -> Void) {
        guard callerIsAdministrator else {
            reply(false, "Only administrators can change DNS for a network profile")
            return
        }
        guard let list = try? JSONDecoder().decode([String].self, from: servers),
              (1...8).contains(list.count), list.allSatisfy(Self.isValidIPLiteral) else {
            reply(false, "Invalid DNS servers for a network profile")
            return
        }
        runProfileDNS(["--dns-profile-set", String(list.count)] + list, reply: reply)
    }

    func releaseProfileDNS(reply: @escaping (Bool, String?) -> Void) {
        guard callerIsAdministrator else {
            reply(false, "Only administrators can change DNS for a network profile")
            return
        }
        runProfileDNS(["--dns-profile-release"], reply: reply)
    }

    /// Sets the proxy of the primary network service for the active network profile. Administrators
    /// only, for the same reason as DNS: it changes how the whole Mac reaches the network. The
    /// settings are checked again here, whatever the app already did.
    func applyProfileProxy(settings: Data, reply: @escaping (Bool, String?) -> Void) {
        guard callerIsAdministrator else {
            reply(false, "Only administrators can change the proxy for a network profile")
            return
        }
        guard let proxy = try? JSONDecoder().decode(ProxySettings.self, from: settings) else {
            reply(false, "Invalid proxy settings for a network profile")
            return
        }
        if let problem = proxy.problem {
            reply(false, problem)
            return
        }
        do {
            try ProxyProfileService.shared.apply(proxy)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func releaseProfileProxy(reply: @escaping (Bool, String?) -> Void) {
        guard callerIsAdministrator else {
            reply(false, "Only administrators can change the proxy for a network profile")
            return
        }
        do {
            try ProxyProfileService.shared.release()
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func applyProfileFirewall(reply: @escaping (Bool, String?) -> Void) {
        guard callerIsAdministrator else {
            reply(false, "Only administrators can turn the firewall on for a network profile")
            return
        }
        do {
            try FirewallProfileService.shared.apply()
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func releaseProfileFirewall(reply: @escaping (Bool, String?) -> Void) {
        guard callerIsAdministrator else {
            reply(false, "Only administrators can restore the firewall after a network profile")
            return
        }
        do {
            try FirewallProfileService.shared.release()
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    /// Empties the system's DNS cache so answers from the previous resolvers are not reused.
    /// Open to every user of the app: it changes nothing but what the Mac has cached.
    func flushDNSCache(reply: @escaping (Bool, String?) -> Void) {
        let flush = runCommand(executable: URL(fileURLWithPath: "/usr/bin/dscacheutil"), arguments: ["-flushcache"], timeout: 10)
        guard flush.exitCode == 0 else {
            reply(false, commandError(flush, fallback: "Unable to flush the DNS cache"))
            return
        }
        let signal = runCommand(executable: URL(fileURLWithPath: "/usr/bin/killall"), arguments: ["-HUP", "mDNSResponder"], timeout: 10)
        reply(signal.exitCode == 0,
              signal.exitCode == 0 ? nil : commandError(signal, fallback: "Unable to restart the DNS responder"))
    }

    // MARK: Listening ports

    /// Every process of the Mac that waits on a port. Administrators only: it shows what other
    /// users and macOS itself are running.
    func listListeningSockets(reply: @escaping (Data?, String?) -> Void) {
        guard callerIsAdministrator else {
            reply(nil, "Only administrators can see the processes of other users")
            return
        }
        guard let sockets = listeningSockets(), let data = try? JSONEncoder().encode(sockets) else {
            reply(nil, "Unable to list listening ports")
            return
        }
        reply(data, nil)
    }

    /// Ends a process of another user or of macOS. The caller must be an administrator with a
    /// valid administrator authorization; the process must still listen on that port, be the one the user saw and not
    /// be one the Mac cannot do without. No other PID is ever signalled.
    func terminateListeningProcess(request: Data, authorization: Data, reply: @escaping (Bool, String?) -> Void) {
        guard callerIsAdministrator else {
            reply(false, "Only administrators can end the processes of other users")
            return
        }
        do {
            try validateAdminAuthorization(authorization)
        } catch {
            reply(false, error.localizedDescription)
            return
        }
        guard let termination = try? JSONDecoder().decode(TerminationRequest.self, from: request) else {
            reply(false, "Invalid request")
            return
        }
        guard let sockets = listeningSockets() else {
            reply(false, "Unable to check the process before ending it")
            return
        }
        if let refusal = ProcessTermination.refusal(for: termination, in: sockets, ownPIDs: [getpid()]) {
            reply(false, refusal)
            return
        }
        let failure = ProcessTermination.signal(termination)
        NSLog("%@ process %d on port %d for uid %d: %@", termination.force ? "Killed" : "Asked to quit",
              termination.pid, termination.port, clientUser.uid, failure ?? "done")
        reply(failure == nil, failure)
    }

    private func listeningSockets() -> [ListeningSocket]? {
        let result = runCommand(executable: URL(fileURLWithPath: "/usr/sbin/lsof"),
                                arguments: ListeningPortParser.lsofArguments, timeout: 10)
        // lsof exits 1 when one of its selections is empty, with the others printed.
        guard result.exitCode == 0 || !result.stdout.isEmpty else { return nil }
        return ProcessInspector.enrich(ListeningPortParser.parse(result.stdout))
    }

    private func runProfileDNS(_ arguments: [String], reply: @escaping (Bool, String?) -> Void) {
        guard let executable = Bundle.main.executableURL else {
            reply(false, "DNS recovery helper is unavailable")
            return
        }
        let result = runCommand(executable: executable, arguments: arguments, timeout: 15)
        reply(result.exitCode == 0,
              result.exitCode == 0 ? nil : commandError(result, fallback: "Unable to update DNS for the network profile"))
    }

    func recoverDNSState(reply: @escaping (Bool, String?) -> Void) {
        let journal = systemRoot.appendingPathComponent("dns-state", isDirectory: true)
        guard fileManager.fileExists(atPath: journal.path) else {
            reply(true, nil)
            return
        }
        guard let executable = Bundle.main.executableURL else {
            reply(false, "DNS recovery helper is unavailable")
            return
        }
        // The DNS journal and root-only CLI are supplied by the DNS recovery change.
        // Never report success if its CLI is absent or its journal cannot be restored.
        let process = Process()
        process.executableURL = executable
        process.arguments = ["--dns-recover"]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            let deadline = ProcessInfo.processInfo.systemUptime + 15
            while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
            if process.isRunning {
                process.terminate()
                let grace = ProcessInfo.processInfo.systemUptime + 1
                while process.isRunning && ProcessInfo.processInfo.systemUptime < grace {
                    Thread.sleep(forTimeInterval: 0.05)
                }
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
                reply(false, "DNS cleanup timed out. Retry quit to restore it.")
                return
            }
            reply(process.terminationStatus == 0,
                  process.terminationStatus == 0 ? nil : "DNS cleanup remains pending. Retry quit to restore it.")
        } catch {
            reply(false, "DNS recovery helper could not start")
        }
    }

    private func wireGuardEnvironment(for engine: RuntimeEngine = .wireGuard) -> [String: String] {
        var environment = ProcessInfo.processInfo.environment
        environment["WG_QUICK_USERSPACE_IMPLEMENTATION"] =
            systemBinDir.appendingPathComponent(engine.userspaceTool).path
        environment["WG_SUDO"] = "1"
        environment["WIRETUNNELS_DNS_HELPER"] = Bundle.main.executableURL?.path
        environment["WIRETUNNELS_DNS_TOKEN"] = UUID().uuidString
        environment.removeValue(forKey: "WIRETUNNELS_DNS_SOCKET_ID")
        return environment
    }

    private func runCommand(
        executable: URL,
        arguments: [String],
        environment: [String: String]? = nil,
        standardInput: String? = nil,
        timeout: TimeInterval = 25
    ) -> (stdout: String, stderr: String, exitCode: Int32) {
        let started = ProcessInfo.processInfo.systemUptime
        let commandID = UUID()
        let name = executable.lastPathComponent
        let operation = arguments.first.flatMap { ["up", "down", "show", "genkey", "pubkey"].contains($0) ? $0 : nil }
        let label = operation.map { "\(name) \($0)" } ?? name
        // Verify the tools this command runs right before launching it, reinstalling them from
        // the helper's own bundle if needed. wg-quick runs wg and wireguard-go itself, and
        // awg-quick runs awg and amneziawg-go, so the quick scripts verify every tool.
        if executable.deletingLastPathComponent().standardizedFileURL == systemBinDir.standardizedFileURL {
            do { try toolInstaller.ensureInstalled(["wg-quick", "awg-quick"].contains(name) ? nil : [name]) }
            catch { return ("", error.localizedDescription, -1) }
        }
        let trace = ["wg-quick", "awg-quick"].contains(name)
        var lastStage = "starting command"
        if trace {
            HelperCommandLog.shared.record(commandID: commandID, command: label, stage: lastStage, elapsed: 0)
        }
        let result = CommandRunner().run(
            executable: executable, arguments: arguments, environment: environment,
            standardInput: standardInput, timeout: timeout, terminationGrace: trace ? 3 : 1, progress: { stage in
                lastStage = stage
                if trace {
                    HelperCommandLog.shared.record(commandID: commandID, command: label, stage: stage,
                                                   elapsed: ProcessInfo.processInfo.systemUptime - started)
                }
            }
        )
        let elapsed = ProcessInfo.processInfo.systemUptime - started
        if trace || result.exitCode != 0 || elapsed >= 1 {
            HelperCommandLog.shared.record(commandID: commandID, command: label,
                stage: result.timedOut ? "timed out during \(result.timeoutStage ?? lastStage)" : "completed",
                elapsed: elapsed, exitCode: result.exitCode, timedOut: result.timedOut)
        }
        if result.timedOut {
            return (result.stdout, "Command \(label) timed out after \(String(format: "%.1f", elapsed))s during \(result.timeoutStage ?? lastStage)", result.exitCode)
        }
        return (result.stdout, result.stderr, result.exitCode)
    }

    private func commandError(
        _ result: (stdout: String, stderr: String, exitCode: Int32),
        fallback: String
    ) -> String {
        let message = result.stderr.isEmpty ? result.stdout : result.stderr
        let trimmedMessage = message.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmedMessage.isEmpty ? fallback : trimmedMessage
    }
}

private enum HelperError: LocalizedError {
    case invalidFile(String)
    case invalidInstalledWg
    case invalidConfig
    case invalidConfigName
    case authorizationRequired
    case managedTunnelExists
    case managedTunnelNotFound
    case privilegedHook(String)
    case controlCharacter
    case accessDenied(String)
    case killSwitch(String)

    var errorDescription: String? {
        switch self {
        case .invalidFile(let name): return "Bundled WireGuard file is invalid: \(name)"
        case .invalidInstalledWg: return "Installed WireGuard binary failed verification"
        case .invalidConfig: return "Tunnel configuration is not valid UTF-8"
        case .invalidConfigName: return "Managed tunnel name is invalid"
        case .authorizationRequired: return "Administrator authorization is required"
        case .managedTunnelExists: return "A managed tunnel with that name already exists"
        case .managedTunnelNotFound: return "Managed tunnel was not found"
        case .privilegedHook(let name):
            return "Tunnel configuration contains forbidden root command hook: \(name)"
        case .controlCharacter:
            return "Tunnel configuration contains control characters"
        case .accessDenied(let reason):
            return reason
        case .killSwitch(let reason):
            return reason
        }
    }
}
