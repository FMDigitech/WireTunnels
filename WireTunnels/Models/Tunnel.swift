import Foundation

enum TunnelScope: String, Codable, Hashable {
    case personal
    case managed
}

/// Which implementation runs a tunnel. Stored as `engine` in tunnels.json, a file the
/// Windows app reads and writes too, so the raw values are part of that contract.
enum TunnelEngine: String, Codable, CaseIterable, Hashable {
    case wireGuard = "wireguard"
    case amneziaWG = "amneziawg"

    /// A config that uses any AmneziaWG-only key needs awg; everything else runs on wg.
    init(usesAmneziaWG: Bool) {
        self = usesAmneziaWG ? .amneziaWG : .wireGuard
    }

    /// The engine a tunnel runs on, given the user's choice (nil = from the config) and whether
    /// the config uses AmneziaWG-only keys. Those keys always win: wg cannot read them, so
    /// choosing WireGuard for such a config would only make the tunnel fail to start.
    static func resolve(preference: TunnelEngine?, usesAmneziaWG: Bool) -> TunnelEngine {
        usesAmneziaWG ? .amneziaWG : (preference ?? .wireGuard)
    }

    var displayName: String {
        switch self {
        case .wireGuard: return "WireGuard"
        case .amneziaWG: return "AmneziaWG"
        }
    }
}

struct ManagedTunnelPolicy: Codable, Equatable, Hashable {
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

/// Device-wide settings set by an administrator, stored root-owned by the helper.
struct SystemSettings: Codable, Equatable {
    var requireAdminToDisableLaunchAtLogin: Bool = false

    init(requireAdminToDisableLaunchAtLogin: Bool = false) {
        self.requireAdminToDisableLaunchAtLogin = requireAdminToDisableLaunchAtLogin
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        requireAdminToDisableLaunchAtLogin = try container.decodeIfPresent(Bool.self, forKey: .requireAdminToDisableLaunchAtLogin) ?? false
    }
}

struct ManagedTunnelUserSession: Identifiable, Codable, Equatable, Hashable {
    var uid: Int
    var username: String
    var connectedAt: Date

    var id: Int { uid }
}

struct Tunnel: Identifiable, Codable, Equatable, Hashable {
    let id: UUID
    var name: String
    var configPath: String          // ~/Library/.../configs/name.conf
    var runtimeConfigPath: String?  // /Library/.../runtime/name.conf (legacy wireguard/ accepted for stop)
    var interfaceName: String?      // utun0, etc. — same as config filename without .conf
    var isActive: Bool
    var isFavorite: Bool
    var autostart: Bool
    var autoConnectRule: AutoConnectRule
    var killSwitchEnabled: Bool
    var ipFamilyLeakWarningAcknowledged: Bool  // user accepted single-family routing; no leak warning
    var address: [String]?      // [Interface] Address — tunnel's own IPs
    var allowedIPs: [String]
    var excludedRoutes: [String]  // CIDR ranges to bypass this tunnel at runtime, routed via the pre-VPN gateway
    var dns: [String]
    var splitDNSDomains: [String]  // when set, this tunnel's DNS answers only for these domains (split DNS)
    var endpoint: String?
    var publicKey: String?
    var localPublicKey: String?  // public key derived from this client's own [Interface] PrivateKey
    var speedTestURL: String?   // user-supplied HTTPS URL for the optional throughput probe — never a built-in default
    var inventoryCommand: InventoryCommand?
    var inventoryAllowedIPs: [String] = []
    var inventoryUpdatedAt: Date?
    /// Whether inventory destinations are blocked outside this tunnel, also while it is down.
    var inventoryBlocksOutsideTunnel = true
    var lastHandshake: Date?
    var rxBytes: Int64
    var txBytes: Int64
    var connectedAt: Date?
    var createdAt: Date
    var updatedAt: Date
    var scope: TunnelScope
    var managedPolicy: ManagedTunnelPolicy?
    var engine: TunnelEngine = .wireGuard
    /// The user's choice of engine. nil means automatic: decided by the config. Optional in
    /// tunnels.json, so older files and the Windows app (which ignores it) keep working.
    var enginePreference: TunnelEngine?
    /// Signing identifiers of the apps that use this tunnel while every other app uses the normal
    /// network (app-based split tunnel). Empty = the tunnel works as usual. Optional in
    /// tunnels.json, so older files and the Windows app (which ignores it) keep working.
    var splitApps: [String] = []

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case configPath
        case runtimeConfigPath
        case interfaceName
        case isActive
        case isFavorite
        case autostart
        case autoConnectRule
        case killSwitchEnabled
        case ipFamilyLeakWarningAcknowledged
        case address
        case allowedIPs
        case excludedRoutes
        case dns
        case splitDNSDomains
        case endpoint
        case publicKey
        case localPublicKey
        case speedTestURL
        case inventoryCommand, inventoryAllowedIPs, inventoryUpdatedAt, inventoryBlocksOutsideTunnel
        case lastHandshake
        case rxBytes
        case txBytes
        case connectedAt
        case createdAt
        case updatedAt
        case scope
        case managedPolicy
        case engine
        case enginePreference
        case splitApps
    }

    init(name: String, configPath: String) {
        self.id = UUID()
        self.name = name
        self.configPath = configPath
        self.runtimeConfigPath = nil
        self.interfaceName = nil
        self.isActive = false
        self.isFavorite = false
        self.autostart = false
        self.autoConnectRule = AutoConnectRule()
        self.killSwitchEnabled = false
        self.ipFamilyLeakWarningAcknowledged = false
        self.allowedIPs = []
        self.excludedRoutes = []
        self.dns = []
        self.splitDNSDomains = []
        self.endpoint = nil
        self.publicKey = nil
        self.localPublicKey = nil
        self.speedTestURL = nil
        self.lastHandshake = nil
        self.rxBytes = 0
        self.txBytes = 0
        self.connectedAt = nil
        self.createdAt = Date()
        self.updatedAt = Date()
        self.scope = .personal
        self.managedPolicy = nil
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)

        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        configPath = try container.decode(String.self, forKey: .configPath)
        runtimeConfigPath = try container.decodeIfPresent(String.self, forKey: .runtimeConfigPath)
        interfaceName = try container.decodeIfPresent(String.self, forKey: .interfaceName)
        isActive = try container.decode(Bool.self, forKey: .isActive)
        isFavorite = try container.decode(Bool.self, forKey: .isFavorite)
        autostart = try container.decode(Bool.self, forKey: .autostart)
        autoConnectRule = try container.decodeIfPresent(AutoConnectRule.self, forKey: .autoConnectRule)
            ?? AutoConnectRule()
        killSwitchEnabled = try container.decodeIfPresent(Bool.self, forKey: .killSwitchEnabled) ?? false
        ipFamilyLeakWarningAcknowledged = try container.decodeIfPresent(Bool.self, forKey: .ipFamilyLeakWarningAcknowledged) ?? false
        address = try container.decodeIfPresent([String].self, forKey: .address)
        allowedIPs = try container.decode([String].self, forKey: .allowedIPs)
        excludedRoutes = try container.decodeIfPresent([String].self, forKey: .excludedRoutes) ?? []
        dns = try container.decode([String].self, forKey: .dns)
        splitDNSDomains = try container.decodeIfPresent([String].self, forKey: .splitDNSDomains) ?? []
        endpoint = try container.decodeIfPresent(String.self, forKey: .endpoint)
        publicKey = try container.decodeIfPresent(String.self, forKey: .publicKey)
        localPublicKey = try container.decodeIfPresent(String.self, forKey: .localPublicKey)
        speedTestURL = try container.decodeIfPresent(String.self, forKey: .speedTestURL)
        inventoryCommand = try container.decodeIfPresent(InventoryCommand.self, forKey: .inventoryCommand)
        inventoryAllowedIPs = try container.decodeIfPresent([String].self, forKey: .inventoryAllowedIPs) ?? []
        inventoryUpdatedAt = try container.decodeIfPresent(Date.self, forKey: .inventoryUpdatedAt)
        inventoryBlocksOutsideTunnel = try container.decodeIfPresent(Bool.self, forKey: .inventoryBlocksOutsideTunnel) ?? true
        lastHandshake = try container.decodeIfPresent(Date.self, forKey: .lastHandshake)
        rxBytes = try container.decode(Int64.self, forKey: .rxBytes)
        txBytes = try container.decode(Int64.self, forKey: .txBytes)
        connectedAt = try container.decodeIfPresent(Date.self, forKey: .connectedAt)
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        updatedAt = try container.decode(Date.self, forKey: .updatedAt)
        scope = try container.decodeIfPresent(TunnelScope.self, forKey: .scope) ?? .personal
        managedPolicy = try container.decodeIfPresent(ManagedTunnelPolicy.self, forKey: .managedPolicy)
        // Files written before the field existed, or by a newer app with an engine this one
        // does not know, must still load: one unreadable value must not drop every tunnel.
        engine = (try? container.decodeIfPresent(TunnelEngine.self, forKey: .engine)) ?? .wireGuard
        enginePreference = try? container.decodeIfPresent(TunnelEngine.self, forKey: .enginePreference)
        splitApps = try container.decodeIfPresent([String].self, forKey: .splitApps) ?? []
    }

    /// Whether the kill switch is armed for this tunnel, regardless of scope —
    /// personal tunnels use their own flag, managed tunnels defer to the
    /// admin-controlled policy pushed from the shared helper store.
    /// Domains routed to this tunnel's DNS servers: the admin-set policy for shared
    /// tunnels, the tunnel's own list otherwise.
    var effectiveSplitDNSDomains: [String] {
        scope == .managed ? (managedPolicy?.splitDNSDomains ?? []) : splitDNSDomains
    }

    /// Route owner of the app-split default routes: the tunnel's id with one byte changed, so they
    /// never share a diff with the tunnel's bypass routes, which use the id itself.
    var appSplitRouteOwner: UUID {
        var bytes = id.uuid
        bytes.15 ^= 0xA5
        return UUID(uuid: bytes)
    }

    var isKillSwitchEnabled: Bool {
        scope == .managed ? (managedPolicy?.killSwitchEnabled ?? false) : killSwitchEnabled
    }
}
