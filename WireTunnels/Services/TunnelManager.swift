import Foundation
import Combine
import AppKit
import ServiceManagement
import Darwin

@MainActor
final class TunnelManager: ObservableObject, TunnelShutdownClient {
    @Published var tunnels: [Tunnel] = [] {
        didSet {
            if oldValue.map(\.id) != tunnels.map(\.id) {
                connectionFeedback.retain(tunnelIDs: Set(tunnels.map(\.id)))
            }
            monitor.observe(tunnels)
        }
    }
    @Published var environment: WireGuardEnvironment = WireGuardEnvironment()
    @Published var isLoading: Bool = false
    @Published var setupStatus: String? = nil
    @Published var errorMessage: String? = nil
    @Published var helperRequiresApproval: Bool = false
    @Published var bundledRuntimeStatus: WireGuardRuntimeStatus?
    @Published var activeWarnings: [TunnelWarning] = []
    /// Leaks of every connected tunnel, for honest route labels; `ipFamilyLeakWarnings` leaves out acknowledged tunnels.
    @Published private(set) var ipFamilyLeaks: [UUID: [IPFamilyLeak]] = [:]
    @Published private(set) var ipFamilyLeakWarnings: [UUID: [IPFamilyLeak]] = [:]
    @Published var isDashboardOpen: Bool = false
    @Published var isInitialized: Bool = false
    @Published private(set) var isShuttingDown = false
    @Published var trafficHistory: [UUID: [TrafficSample]] = [:]
    @Published var hopChains: [HopChain] = []
    @Published var systemSettings = SystemSettings()
    @Published private(set) var connectionFeedback = TunnelConnectionFeedback()
    @Published var refreshingInventories: Set<UUID> = []
    @Published var inventoryErrors: [UUID: String] = [:]
    /// Tunnels whose policy in the helper may differ from the saved one, until the helper accepts it again.
    @Published var unconfirmedInventories: Set<UUID> = []
    var inventoryGenerations: [UUID: UUID] = [:]
    var inventoryTasks: [UUID: Task<[String], Error>] = [:]
    let currentUserIsAdministrator = TunnelManager.currentUserIsAdministrator()

    private var trafficSnapshots: [UUID: (rx: Int64, tx: Int64, time: Date)] = [:]
    private let maxTrafficSamples = 20

    let commandService: WireGuardCommandService
    let networkMonitor: NetworkMonitorService
    private let repository: TunnelRepository
    private let hopChainRepository = HopChainRepository()
    let networkProfiles: NetworkProfileManager
    let networkDoctor = NetworkDoctor()
    let meshVPNs = MeshVPNManager()
    let monitor = LinkQualityMonitor()
    let devTools = DevToolsManager()
    let ports: PortsManager
    let network = NetworkHistoryManager()
    let checkup = NetworkCheckupManager()
    let machines = MachinesManager()
    var currentWiFiName: String? { networkMonitor.currentSSID }
    var activeNetworkProfileName: String? {
        networkProfiles.profiles.first { $0.id == networkProfiles.activeProfileID }?.name
    }
    private let configStorage: ConfigStorageService
    private let parser = WireGuardConfigParser()
    private let toolLocator = WireGuardToolLocator()
    private let log: LogService
    private let notificationService: NotificationService
    private let resetService = AppDataResetService.shared
    private lazy var statusMonitor = StatusMonitorService(commandService: commandService)
    private var pollingTask: Task<Void, Never>?
    private var networkCancellable: AnyCancellable?
    private lazy var networkChangeScheduler = NetworkChangeScheduler(
        evaluateRules: { [weak self] in
            await self?.evaluateNetworkRulesWhenIdle()
            await self?.checkIPFamilyRoutes()
        },
        reconnect: { [weak self] in await self?.handleLocalAddressChange() }
    )
    /// Guards against overlapping restart passes — a DHCP renewal detected right
    /// around a system wake would otherwise trigger two concurrent stop/start
    /// cycles on the same tunnel interfaces.
    private var isRestartingActiveTunnelInterfaces = false
    private var recovery = TunnelRecovery()
    static let autoRecoveryKey = "reconnectUnresponsiveTunnels"
    private let shutdownCoordinator = TunnelShutdownCoordinator()
    private var pollingInProgress = false
    private var networkSettingsOperations = 0
    private var disconnectingTunnels: Set<UUID> = []

    /// True while a connect, a disconnect or an inventory change runs for the tunnel.
    func isTunnelBusy(_ id: UUID) -> Bool { connectingTunnels.contains(id) || disconnectingTunnels.contains(id) }
    var connectingTunnels: Set<UUID> = []
    /// The part of `connectingTunnels` that is a restart of a running tunnel.
    private var reconnectingTunnels: Set<UUID> = []
    /// Restarting tunnels the user asked to disconnect; the restart removes the ones it leaves down.
    private var stopRequests: Set<UUID> = []

    /// A restart can be ended with Disconnect, unlike a first connect.
    func canStopReconnect(_ tunnel: Tunnel) -> Bool { tunnel.isActive && reconnectingTunnels.contains(tunnel.id) }
    private var connectingChains: Set<UUID> = []
    private var statusFailureReported = false
    /// Raw managed-tunnel snapshot from the last successful `loadManagedTunnels()`
    /// call, before live runtime state (isActive/rxBytes/etc.) is merged in — used
    /// to log only on a real change (an admin editing/adding/removing a tunnel),
    /// not on every ~10s poll or every byte of traffic.
    private var lastLoadedManagedTunnels: [Tunnel] = []
    /// Tunnels currently protected by a kill switch, i.e. PF is (or should be)
    /// blocking non-tunnel traffic for them. Not a pure function of `isActive` —
    /// a tunnel that drops unexpectedly stays in this set until it reconnects or
    /// the user explicitly disarms it; that persistence is the entire feature.
    private var killSwitchArmedTunnelIDs: Set<UUID> = []
    /// Last successfully-resolved interface/endpoint per armed tunnel. Kept
    /// independent of `Tunnel.interfaceName`/`endpoint` (which some failure paths
    /// clear back to nil) so a tunnel that drops keeps blocking with the last
    /// rules it was actually armed with, rather than silently losing its entry
    /// the next time any other tunnel's kill switch state changes.
    private var killSwitchLastKnownEntry: [UUID: KillSwitchEntry] = [:]
    private var lastSyncedSplitDNS: [SplitDNSEntry]?
    /// Routing each active tunnel was started with. A saved edit only takes effect on reconnect,
    /// so leak checks read this instead of the tunnel's current config.
    private var runningRouting: [UUID: TunnelRouting] = [:]
    private var routeBypassedFamilies: Set<IPFamily> = []

    let appSplit = AppSplitProxyService()

    // MARK: - Initialization

    init(commandService: WireGuardCommandService? = nil, networkMonitor: NetworkMonitorService? = nil,
         repository: TunnelRepository? = nil, configStorage: ConfigStorageService? = nil,
         log: LogService? = nil, notificationService: NotificationService? = nil,
         automaticallyInitialize: Bool = true) {
        let commandService = commandService ?? WireGuardCommandService()
        let networkMonitor = networkMonitor ?? NetworkMonitorService()
        self.commandService = commandService
        self.networkMonitor = networkMonitor
        self.repository = repository ?? TunnelRepository()
        self.configStorage = configStorage ?? ConfigStorageService()
        self.log = log ?? .shared
        self.notificationService = notificationService ?? .shared
        self.networkProfiles = NetworkProfileManager(commandService: commandService, networkMonitor: networkMonitor)
        self.ports = PortsManager(commandService: commandService)
        guard automaticallyInitialize else { return }
        monitor.attach { [weak self] in self?.tunnels.filter(\.isActive) ?? [] }
        monitor.onEvent = { [weak self] event in self?.network.record(event) }
        network.onVPNLost = { [weak self] event in
            guard let self else { return }
            self.log.warning("\(event.title): \(event.detail)")
            Task { try? await self.notificationService.postNetworkAlert(title: event.title, body: event.detail) }
        }
        network.start { [weak self] in
            let tunnels = self?.tunnels ?? []
            return NetworkHistoryManager.State(
                busy: tunnels.contains { self?.isTunnelBusy($0.id) == true },
                ownInterfaces: Set(tunnels.filter(\.isActive).compactMap(\.interfaceName)),
                wifiName: self?.networkMonitor.currentSSID)
        }
        // Relay networkMonitor changes so views observing TunnelManager redraw on network state changes
        networkCancellable = self.networkMonitor.objectWillChange
            .sink { [weak self] in self?.objectWillChange.send() }
        self.networkMonitor.onNetworkChange = { [weak self] in
            self?.networkChangeScheduler.schedule()
        }
        self.networkMonitor.onPhysicalAddressesChange = { [weak self] in
            await self?.checkIPFamilyRoutes()
        }
        self.networkMonitor.onSystemWake = { [weak self] in
            await self?.handleSystemWake()
        }
        self.networkMonitor.onLocalAddressChange = { [weak self] in
            self?.networkChangeScheduler.schedule(addressChanged: true)
        }
        appSplit.onApproved = { [weak self] in
            Task { await self?.refreshAppSplitProxy() }
        }
        Task { await initialize() }
    }

    func initialize() async {
        isLoading = true
        setupStatus = nil
        defer {
            isLoading = false
            setupStatus = nil
            isInitialized = true
        }

        log.info("App initializing")

        // Load persisted personal tunnels first
        do {
            tunnels = try repository.load().filter { $0.scope == .personal }
            if let warning = repository.recoveryWarning { reportStorageIssue(warning) }
        } catch {
            reportStorageIssue("Unable to load saved tunnels: \(error.localizedDescription)")
        }
        log.info("Loaded \(tunnels.count) tunnels from storage")

        networkProfiles.load()
        devTools.load()
        networkProfiles.performTunnelAction = { [weak self] action in
            guard let self, let tunnel = self.tunnels.first(where: { $0.id == action.tunnelID }) else { return }
            switch action.kind {
            case .connect:
                guard !tunnel.isActive, !self.connectingTunnels.contains(tunnel.id) else { return }
                self.log.info("Network profile connects \(tunnel.name)")
                await self.connectTunnel(tunnel, isAutoConnect: true)
            case .disconnect:
                guard tunnel.isActive else { return }
                self.log.info("Network profile disconnects \(tunnel.name)")
                _ = await self.disconnectTunnel(tunnel)
            }
        }

        do {
            hopChains = try hopChainRepository.load()
            if let warning = hopChainRepository.recoveryWarning { reportStorageIssue(warning) }
        } catch {
            reportStorageIssue("Unable to load saved multi-hop chains: \(error.localizedDescription)")
        }

        // Backfill publicKey / address for tunnels saved before these fields were populated
        var needsSave = false
        for index in tunnels.indices where tunnels[index].publicKey == nil || tunnels[index].address == nil || tunnels[index].localPublicKey == nil {
            if let parsed = try? parser.parse(contentsOf: URL(fileURLWithPath: tunnels[index].configPath)) {
                if tunnels[index].publicKey == nil, let key = parsed.peerPublicKey {
                    tunnels[index].publicKey = key
                    needsSave = true
                }
                if tunnels[index].address == nil {
                    tunnels[index].address = parsed.address
                    needsSave = true
                }
                if tunnels[index].localPublicKey == nil,
                   let key = parsed.privateKey.flatMap({ WireGuardKey.publicKey(fromPrivateKey: $0) }) {
                    tunnels[index].localPublicKey = key
                    needsSave = true
                }
            }
        }
        // Configs imported before AmneziaWG keys were recognised: the file says which engine it needs.
        for index in tunnels.indices where tunnels[index].scope == .personal {
            if let parsed = try? parser.parse(contentsOf: URL(fileURLWithPath: tunnels[index].configPath)) {
                let engine = TunnelEngine.resolve(preference: tunnels[index].enginePreference, usesAmneziaWG: parsed.usesAmneziaWG)
                if tunnels[index].engine != engine {
                    tunnels[index].engine = engine
                    needsSave = true
                }
            }
        }
        if needsSave { savePersonalTunnelsOnly() }

        // Helper setup can update its own error message. Preserve a storage
        // warning until initialization finishes so recovery is visible to users.
        let startupStorageIssue = errorMessage
        defer {
            if let startupStorageIssue {
                let messages = [errorMessage, startupStorageIssue].compactMap { $0 }
                errorMessage = Array(NSOrderedSet(array: messages))
                    .compactMap { $0 as? String }.joined(separator: "\n")
            }
        }

        // Detect environment
        setupStatus = "Detecting environment…"
        errorMessage = nil
        bundledRuntimeStatus = toolLocator.inspectBundledRuntime()
        environment = toolLocator.detect()
        let helperStatus = await effectiveHelperStatus()
        environment.helperInstalled = helperStatus.installed
        helperRequiresApproval = helperStatus.requiresApproval

        if helperRequiresApproval {
            let message = "Enable the privileged helper in System Settings, then run Re-detect."
            log.error(message)
            errorMessage = message
            return
        }

        var shouldReplaceHelper = false
        if environment.helperInstalled {
            setupStatus = "Checking privileged helper…"
            do {
                let version: String
                if let knownVersion = helperStatus.version {
                    version = knownVersion
                } else {
                    version = try await commandService.helperVersion()
                }
                log.info("Privileged helper reachable (version \(version))")
                if await helperNeedsReplacement(version: version) {
                    shouldReplaceHelper = true
                    log.warning(
                        "Privileged helper version/protocol is stale; version \(version), expected \(WireGuardCommandService.expectedHelperVersion)"
                    )
                }
            } catch {
                // Daemon may still be starting — wait 2s and retry once before replacing
                log.info("Helper check failed, retrying in 2s… (\(error.localizedDescription))")
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                do {
                    let version = try await commandService.helperVersion()
                    log.info("Privileged helper reachable after retry (version \(version))")
                    if await helperNeedsReplacement(version: version) {
                        shouldReplaceHelper = true
                        log.warning(
                            "Privileged helper version/protocol is stale; version \(version), expected \(WireGuardCommandService.expectedHelperVersion)"
                        )
                    }
                } catch {
                    shouldReplaceHelper = true
                    log.error("Registered helper is unreachable: \(error.localizedDescription)")
                    logHelperLaunchdDiagnostics()
                }
            }
        }

        // Install helper if needed, replacing stale registrations that cannot launch.
        if !environment.helperInstalled || shouldReplaceHelper {
            setupStatus = "Installing privileged helper (system prompt may appear)…"
            do {
                log.info(shouldReplaceHelper
                         ? "Replacing stale privileged helper"
                         : "Installing privileged helper")
                try await commandService.installHelper(replacingExisting: shouldReplaceHelper)
                environment.helperInstalled = true
                helperRequiresApproval = false
                log.info("Helper installed successfully")
            } catch {
                helperRequiresApproval = commandService.helperRequiresApproval()
                log.error("Helper installation failed: \(error.localizedDescription)")
                let stale = logHelperLaunchdDiagnostics()
                errorMessage = stale
                    ? WireGuardCommandService.staleRegistrationRecoveryMessage
                    : error.localizedDescription
                return
            }
        }

        setupStatus = "Preparing WireGuard tools…"
        guard await refreshToolStatus() else { return }

        await loadManagedTunnels()

        // Initial status refresh — retry once for login-at-startup timing where
        // the helper XPC channel may still be settling after launchd activation.
        setupStatus = "Refreshing tunnel status…"
        await refreshStatus(reportError: false)
        if statusFailureReported {
            log.info("Initial status refresh failed, retrying in 2s…")
            statusFailureReported = false
            errorMessage = nil
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            await refreshStatus(reportError: false)
        }

        // Only users of app-based split touch the network extension at launch.
        // Not awaited: it waits for the user to allow the extension, and launch must not.
        if tunnels.contains(where: { !$0.splitApps.isEmpty }) { Task { await refreshAppSplitProxy() } }

        for tunnel in tunnels where tunnel.inventoryCommand != nil {
            do {
                try await protectInventory(tunnel)
                if tunnel.isActive {
                    try await applyCachedInventory(tunnel)
                    Task { await self.refreshInventory(for: tunnel) }
                }
            } catch { inventoryErrors[tunnel.id] = error.localizedDescription }
        }

        // Flush any stale kill-switch PF state left over from a previous crash or
        // force-quit, then immediately re-arm protection for tunnels already
        // running (the helper's wg-quick process outlives the app, so a tunnel
        // can still be genuinely connected across a relaunch) before polling or
        // auto-connect starts.
        killSwitchArmedTunnelIDs.removeAll()
        killSwitchLastKnownEntry.removeAll()
        await syncKillSwitchState()
        await syncSplitDNSState()
        for tunnel in tunnels where tunnel.isActive && tunnel.isKillSwitchEnabled {
            await armKillSwitch(for: tunnel)
        }

        // Start polling loop (2s — feeds real-time charts and status)
        startPolling()

        // Run auto-connect check based on current network state at launch
        isLoading = false
        setupStatus = nil
        isInitialized = true
        await handleNetworkChange()
    }

    func redetectEnvironment() async {
        guard !isLoading else {
            log.info("Environment re-detection skipped because another operation is active")
            return
        }

        isLoading = true
        setupStatus = "Re-detecting WireGuard environment…"
        errorMessage = nil
        defer {
            isLoading = false
            setupStatus = nil
        }

        log.info("Environment re-detection started")
        bundledRuntimeStatus = toolLocator.inspectBundledRuntime()
        let toolsVerified = environment.binariesInstalled
        environment = toolLocator.detect()
        // Keep the helper's last answer until it is asked again below.
        environment.binariesInstalled = toolsVerified
        let helperStatus = await effectiveHelperStatus()
        environment.helperInstalled = helperStatus.installed
        helperRequiresApproval = helperStatus.requiresApproval

        if helperRequiresApproval {
            // Waiting for user to approve in System Settings — not an error worth surfacing
            log.info("Privileged helper pending approval in System Settings")
            return
        }

        guard environment.helperInstalled else {
            errorMessage = "Privileged helper is not installed."
            log.error(errorMessage ?? "Privileged helper is not installed")
            return
        }

        // Verify helper connectivity, with one retry for daemon startup delay
        setupStatus = "Checking privileged helper…"
        commandService.invalidateConnection()
        var verifiedVersion: String
        do {
            if let knownVersion = helperStatus.version {
                verifiedVersion = knownVersion
            } else {
                verifiedVersion = try await commandService.helperVersion()
            }
        } catch {
            // Daemon may still be starting after approval — wait 2s and retry once
            log.info("Helper check failed, retrying in 2s… (\(error.localizedDescription))")
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            do {
                verifiedVersion = try await commandService.helperVersion()
            } catch {
                log.error("Helper still unreachable: \(error.localizedDescription)")
                let stale = logHelperLaunchdDiagnostics()
                // Unregister + re-register clears stale BTM/launchd records left
                // behind when the app bundle was replaced after registration.
                do {
                    log.info("Attempting helper re-registration to repair launchd record")
                    setupStatus = "Repairing privileged helper registration…"
                    try await commandService.installHelper(replacingExisting: true)
                    commandService.invalidateConnection()
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    verifiedVersion = try await commandService.helperVersion()
                    log.info("Helper reachable after re-registration (version \(verifiedVersion))")
                } catch {
                    helperRequiresApproval = commandService.helperRequiresApproval()
                    logHelperLaunchdDiagnostics()
                    errorMessage = stale
                        ? WireGuardCommandService.staleRegistrationRecoveryMessage
                        : error.localizedDescription
                    log.error("Environment re-detection failed: \(error.localizedDescription)")
                    return
                }
            }
        }
        if await helperNeedsReplacement(version: verifiedVersion) {
            do {
                log.info("Replacing stale same-version privileged helper")
                setupStatus = "Updating privileged helper…"
                try await commandService.installHelper(replacingExisting: true)
                commandService.invalidateConnection()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                verifiedVersion = try await commandService.helperVersion()
                let replacementStillNeeded = await helperNeedsReplacement(version: verifiedVersion)
                guard !replacementStillNeeded else {
                    errorMessage = "Privileged helper is stale. Reinstall the helper."
                    log.error(errorMessage ?? "Privileged helper is stale")
                    return
                }
            } catch {
                errorMessage = error.localizedDescription
                log.error("Privileged helper replacement failed: \(error.localizedDescription)")
                return
            }
        }

        setupStatus = "Preparing WireGuard tools…"
        guard await refreshToolStatus() else { return }

        await loadManagedTunnels()

        setupStatus = "Refreshing tunnel status…"
        await refreshStatus()
        startPolling()
        log.info("Environment re-detection complete; environment ready")
    }

    /// Logs SMAppService + launchd views of the helper daemon. Returns true when
    /// launchd holds a stale registration it refuses to spawn — the state where
    /// the UI shows "Helper: active" but every XPC call times out.
    @discardableResult
    private func logHelperLaunchdDiagnostics() -> Bool {
        log.info("SMAppService helper status: \(commandService.helperStatusDescription)")
        let diag = WireGuardCommandService.launchdDiagnostics()
        log.error("launchd state for helper: \(diag.summary)")
        if diag.staleRegistration {
            log.error(
                "Diagnosis: stale launchd/BTM registration — launchd keeps the XPC endpoint alive but refuses to spawn the helper (EX_CONFIG / spawn scheduled). Usually caused by replacing the app bundle after registration."
            )
        }
        return diag.staleRegistration
    }

    func refreshHelperRegistrationStatus() async {
        let wasInstalled = environment.helperInstalled
        let requiredApproval = helperRequiresApproval
        let helperStatus = await effectiveHelperStatus()
        let isInstalled = helperStatus.installed
        let nowRequiresApproval = helperStatus.requiresApproval

        if environment.helperInstalled != isInstalled {
            environment.helperInstalled = isInstalled
        }
        if helperRequiresApproval != nowRequiresApproval {
            helperRequiresApproval = nowRequiresApproval
        }

        if isInstalled && !nowRequiresApproval && (!wasInstalled || requiredApproval) {
            await redetectEnvironment()
        }
    }

    /// Asks the helper whether its WireGuard tools are ready. The helper installs them from
    /// its own bundle at start and reinstalls them whenever they fail verification, so the
    /// app only reports the result; asking again (Re-detect) also retries a failed install.
    private func refreshToolStatus() async -> Bool {
        var problem: String?
        do {
            do {
                problem = try await commandService.toolStatus()
            } catch {
                // Retry once for transient XPC failures: the helper may still be starting
                // after launchd activation (e.g. the user just enabled it in Settings).
                let isConnectionError: Bool
                if case CommandError.connectionFailed = error { isConnectionError = true }
                else if case CommandError.connectionInterrupted(_) = error { isConnectionError = true }
                else { isConnectionError = false }
                guard isConnectionError else { throw error }
                commandService.invalidateConnection()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                problem = try await commandService.toolStatus()
            }
        } catch {
            problem = error.localizedDescription
        }
        let helperInstalled = environment.helperInstalled
        environment = toolLocator.detect()
        environment.helperInstalled = helperInstalled
        environment.binariesInstalled = problem == nil
        if let problem {
            log.error("WireGuard tools are unavailable: \(problem)")
            errorMessage = "WireGuard tools are unavailable: \(problem)"
            return false
        }
        log.info("WireGuard tools verified by the privileged helper")
        return true
    }

    // MARK: - Tunnel Operations

    var menuBarConnectionStatus: TunnelConnectionStatus {
        connectionFeedback.menuBarStatus(hasActiveTunnels: hasActiveTunnels)
    }

    func connectionStatus(for tunnel: Tunnel) -> TunnelConnectionStatus? {
        connectionFeedback.status(for: tunnel.id, isActive: tunnel.isActive)
    }

    /// A tunnel nobody asked to stop is down: no alert over the user's work, but a system
    /// notification (if enabled in Settings), so it is seen with the app in the background.
    private func reportDrop(_ tunnel: Tunnel, message: String) async {
        await reportTunnelFailure(tunnel, message: message, automatic: true)
        try? await notificationService.postError(tunnelName: tunnel.name, message: message)
    }

    private func reportTunnelFailure(_ tunnel: Tunnel, message: String, automatic: Bool) async {
        monitor.recordError(tunnel, message: message)
        if let alert = connectionFeedback.failed(tunnel.id, message: message, automatic: automatic) {
            errorMessage = alert
            try? await notificationService.postError(tunnelName: tunnel.name, message: message)
        }
    }

    /// - Parameter suppressSystemDNS: When true, the tunnel's own `DNS =` entry is
    ///   dropped from the staged runtime config, so wg-quick never touches system
    ///   DNS for this connection. Used for a hop chain's hop leg: the hop never
    ///   resolves hostnames itself (the exit's endpoint is already resolved to a
    ///   literal IP before the chain connects, see `exitRouteEntry`), and if it also
    ///   applied its own DNS, the exit leg's `networksetup -getdnsservers` snapshot —
    ///   taken as its "pre-tunnel" baseline — would capture the hop's VPN DNS instead
    ///   of the real one, leaving a VPN-looking DNS entry behind after the exit
    ///   disconnects (the hop is still up at that point).
    func connectTunnel(_ tunnel: Tunnel, isAutoConnect: Bool = false, suppressSystemDNS: Bool = false) async {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return }
        let liveTunnel = tunnels[index]
        if let chain = activeOrBusyChain(containing: liveTunnel.id), !connectingChains.contains(chain.id) {
            let message = "\(liveTunnel.name) is part of a multi-hop chain; connect or disconnect the chain instead."
            log.warning(message)
            await reportTunnelFailure(liveTunnel, message: message, automatic: isAutoConnect)
            return
        }
        guard canConnectTunnels else {
            if isShuttingDown { return }
            let message = connectionUnavailableReason ?? "WireTunnels is not ready to connect."
            log.warning(message)
            await reportTunnelFailure(liveTunnel, message: message, automatic: isAutoConnect)
            return
        }
        if liveTunnel.autoConnectRule.disconnect.enabled,
           networkMonitor.matchesDisconnect(liveTunnel) {
            if !isAutoConnect {
                errorMessage = "This tunnel is blocked by its on-demand disconnect rule for the current network."
            }
            return
        }
        // Prevent double-connect race: NWPathMonitor fires when wireguard-go creates
        // the utun interface, potentially triggering a second auto-connect before the
        // XPC call for the first one has returned and set isActive = true.
        guard !connectingTunnels.contains(liveTunnel.id), !disconnectingTunnels.contains(liveTunnel.id) else {
            log.info("Connect already in progress for \(liveTunnel.name), skipping")
            return
        }
        connectingTunnels.insert(liveTunnel.id)
        connectionFeedback.begin(liveTunnel.id, reconnecting: connectionFeedback.issues[liveTunnel.id] != nil)
        defer {
            connectingTunnels.remove(liveTunnel.id)
            connectionFeedback.finish(liveTunnel.id)
        }
        if !isAutoConnect { networkMonitor.userDidConnect(liveTunnel.id) }
        log.info("\(isAutoConnect ? "Auto-connecting" : "Starting") tunnel: \(liveTunnel.name)")
        let connectStarted = ProcessInfo.processInfo.systemUptime
        log.info("Connect \(liveTunnel.name): active tunnels=\(tunnels.filter(\.isActive).count), scope=\(liveTunnel.scope.rawValue), helper=\(commandService.helperStatusDescription)")

        // Copy config to runtime dir via helper
        let runtimePath = AppPaths.runtimeConfigDir
            .appendingPathComponent(URL(fileURLWithPath: liveTunnel.configPath).lastPathComponent).path

        do {
            if liveTunnel.scope == .managed {
                guard liveTunnel.managedPolicy?.usersCanConnect ?? true else {
                    throw CommandError.managedTunnelFailed("Users are not allowed to connect this managed tunnel")
                }
            }

            let stagedRuntimePath: String
            if liveTunnel.scope == .managed {
                stagedRuntimePath = try await log.timed("Connect \(liveTunnel.name): staging managed config") {
                    try await self.commandService.stageManagedConfig(id: liveTunnel.id)
                }
            } else {
                var sourcePath = liveTunnel.configPath
                var dnsStrippedTempURL: URL?
                // Split DNS replaces the system-wide DNS wg-quick would set with
                // domain-scoped resolvers installed by the helper after connect.
                if !liveTunnel.splitApps.isEmpty {
                    let tempURL = try Self.writeAppSplitConfig(from: liveTunnel.configPath)
                    dnsStrippedTempURL = tempURL
                    sourcePath = tempURL.path
                } else if suppressSystemDNS || !liveTunnel.effectiveSplitDNSDomains.isEmpty {
                    let tempURL = try Self.writeConfigWithoutDNS(from: liveTunnel.configPath)
                    dnsStrippedTempURL = tempURL
                    sourcePath = tempURL.path
                }
                defer { if let dnsStrippedTempURL { try? FileManager.default.removeItem(at: dnsStrippedTempURL) } }
                try await log.timed("Connect \(liveTunnel.name): staging personal config") {
                    try await self.commandService.copyConfig(from: sourcePath, to: runtimePath, engine: liveTunnel.engine)
                }
                stagedRuntimePath = runtimePath
            }
            if liveTunnel.inventoryCommand != nil {
                try await protectInventory(liveTunnel)
            }
            try await log.timed("Connect \(liveTunnel.name): starting WireGuard") {
                try await self.commandService.startTunnel(configPath: stagedRuntimePath)
            }
            runningRouting[liveTunnel.id] = TunnelRouting(liveTunnel)
            if liveTunnel.scope == .managed {
                do {
                    try await commandService.markManagedTunnelConnected(id: liveTunnel.id)
                } catch {
                    log.warning("Unable to record connected user for \(liveTunnel.name): \(error.localizedDescription)")
                }
            }

            guard let index = tunnels.firstIndex(where: { $0.id == liveTunnel.id }) else { throw InventoryError.staleOperation }
            tunnels[index].isActive = true
            tunnels[index].connectedAt = Date()
            tunnels[index].runtimeConfigPath = stagedRuntimePath
            tunnels[index].interfaceName = URL(fileURLWithPath: stagedRuntimePath)
                .deletingPathExtension().lastPathComponent
            tunnels[index].updatedAt = Date()
            savePersonalTunnelsOnly()
            updateWarnings()
            let statusConfirmed = await log.timed("Connect \(liveTunnel.name): confirming runtime status") {
                await self.refreshStatus(reportError: !isAutoConnect)
            }
            if let current = tunnels.first(where: { $0.id == liveTunnel.id }), current.isKillSwitchEnabled {
                await armKillSwitch(for: current)
            }
            if let current = tunnels.first(where: { $0.id == liveTunnel.id }), !current.excludedRoutes.isEmpty {
                await syncExcludedRoutes(for: current)
            }
            if let current = tunnels.first(where: { $0.id == liveTunnel.id }), !current.splitApps.isEmpty {
                await syncAppSplitRoutes(for: current)
                await refreshAppSplitProxy()
            }
            await checkIPFamilyRoutes()
            await syncSplitDNSState()
            if liveTunnel.inventoryCommand != nil {
                try await applyCachedInventory(liveTunnel)
                Task { await self.refreshInventory(for: liveTunnel) }
            }
            connectionFeedback.completeConnection(liveTunnel.id, isActive: statusConfirmed && tunnels[index].isActive)
            if !statusConfirmed || !tunnels[index].isActive {
                log.warning("Tunnel \(liveTunnel.name): startup completed but runtime connection is unconfirmed")
            } else {
                log.info("Tunnel \(liveTunnel.name) connected in \(String(format: "%.3f", ProcessInfo.processInfo.systemUptime - connectStarted))s; interface=\(tunnels[index].interfaceName ?? "unknown")")
            }
            if !isAutoConnect && statusConfirmed && tunnels[index].isActive {
                FeedbackStats.recordConnection()
                try? await notificationService.postConnected(tunnelName: liveTunnel.name)
            }
        } catch {
            log.error("Failed to connect \(liveTunnel.name) after \(String(format: "%.3f", ProcessInfo.processInfo.systemUptime - connectStarted))s: \(error.localizedDescription)")
            await reportTunnelFailure(liveTunnel,
                message: "Failed to connect \(liveTunnel.name): \(error.localizedDescription)",
                automatic: isAutoConnect)
        }
    }

    @discardableResult
    func disconnectTunnel(_ tunnel: Tunnel, isAutoDisconnect: Bool = false) async -> Bool {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return false }
        let liveTunnel = tunnels[index]
        if let chain = activeOrBusyChain(containing: liveTunnel.id), !connectingChains.contains(chain.id) {
            let message = "\(liveTunnel.name) is part of a multi-hop chain; connect or disconnect the chain instead."
            log.warning(message)
            await reportTunnelFailure(liveTunnel, message: message, automatic: isAutoDisconnect)
            return false
        }
        // Disconnect wins over a restart: it ends down, or is stopped below as soon as it is over (#51).
        if !isAutoDisconnect, reconnectingTunnels.contains(liveTunnel.id),
           liveTunnel.managedPolicy?.usersCanDisconnect != false {
            guard stopRequests.insert(liveTunnel.id).inserted else { return false }
            networkMonitor.userDidDisconnect(liveTunnel.id)
            log.info("Disconnect \(liveTunnel.name): requested during a reconnect")
            while reconnectingTunnels.contains(liveTunnel.id) { try? await Task.sleep(nanoseconds: 50_000_000) }
            guard stopRequests.remove(liveTunnel.id) != nil else {
                await checkIPFamilyRoutes()
                if !isShuttingDown { try? await notificationService.postDisconnected(tunnelName: liveTunnel.name) }
                return true
            }
        }
        guard !connectingTunnels.contains(liveTunnel.id), !disconnectingTunnels.contains(liveTunnel.id) else { return false }
        disconnectingTunnels.insert(liveTunnel.id)
        defer { disconnectingTunnels.remove(liveTunnel.id) }
        if !isAutoDisconnect { networkMonitor.userDidDisconnect(liveTunnel.id) }
        log.info("\(isAutoDisconnect ? "Auto-disconnecting" : "Stopping") tunnel: \(liveTunnel.name)")
        let disconnectStarted = ProcessInfo.processInfo.systemUptime

        let configPath = liveTunnel.runtimeConfigPath ?? liveTunnel.configPath
        log.info("Disconnect \(liveTunnel.name): runtime config=\(URL(fileURLWithPath: configPath).lastPathComponent), interface=\(liveTunnel.interfaceName ?? "unknown")")

        do {
            if liveTunnel.inventoryCommand != nil { try await protectInventory(liveTunnel) }
            if liveTunnel.scope == .managed,
               liveTunnel.managedPolicy?.usersCanDisconnect == false {
                throw CommandError.managedTunnelFailed("Users are not allowed to disconnect this managed tunnel")
            }
            try await commandService.stopTunnel(configPath: configPath)
            try await finalizeStoppedTunnel(liveTunnel)
            await checkIPFamilyRoutes()
            log.info("Tunnel \(liveTunnel.name) disconnected in \(String(format: "%.3f", ProcessInfo.processInfo.systemUptime - disconnectStarted))s")
            if !isAutoDisconnect && !isShuttingDown {
                try? await notificationService.postDisconnected(tunnelName: liveTunnel.name)
            }
            return true
        } catch {
            log.error("Failed to disconnect \(liveTunnel.name) after \(String(format: "%.3f", ProcessInfo.processInfo.systemUptime - disconnectStarted))s: \(error.localizedDescription)")
            await reportTunnelFailure(liveTunnel,
                message: "Failed to disconnect \(liveTunnel.name): \(error.localizedDescription)",
                automatic: isAutoDisconnect)
            return false
        }
    }

    /// Completes an intentional stop, including one made during a network restart.
    private func finalizeStoppedTunnel(_ liveTunnel: Tunnel) async throws {
        var stoppedAppSplitTunnel = false
        if killSwitchArmedTunnelIDs.contains(liveTunnel.id) {
            await disarmKillSwitch(for: liveTunnel)
        }
        if !liveTunnel.excludedRoutes.isEmpty {
            try? await commandService.syncRoutes(ownerId: liveTunnel.id, entries: [])
        }
        if !liveTunnel.splitApps.isEmpty {
            try? await commandService.syncRoutes(ownerId: liveTunnel.appSplitRouteOwner, entries: [])
            stoppedAppSplitTunnel = true
        }
        if liveTunnel.scope == .managed {
            do {
                try await commandService.markManagedTunnelDisconnected(id: liveTunnel.id)
            } catch {
                log.warning("Unable to clear connected user for \(liveTunnel.name): \(error.localizedDescription)")
            }
        }
        guard let index = tunnels.firstIndex(where: { $0.id == liveTunnel.id }) else { throw InventoryError.staleOperation }
        tunnels[index].isActive = false
        tunnels[index].connectedAt = nil
        tunnels[index].runtimeConfigPath = nil
        tunnels[index].interfaceName = nil
        tunnels[index].lastHandshake = nil
        tunnels[index].rxBytes = 0
        tunnels[index].txBytes = 0
        tunnels[index].updatedAt = Date()
        trafficHistory.removeValue(forKey: liveTunnel.id)
        trafficSnapshots.removeValue(forKey: liveTunnel.id)
        savePersonalTunnelsOnly()
        updateWarnings()
        await syncSplitDNSState()
        if stoppedAppSplitTunnel { await refreshAppSplitProxy() }
        connectionFeedback.disconnected(liveTunnel.id)
    }

    // MARK: - Config Management

    @discardableResult
    func duplicateTunnel(_ tunnel: Tunnel) throws -> Tunnel {
        guard let source = tunnels.first(where: { $0.id == tunnel.id }) else {
            throw TunnelDuplicationError.tunnelNotFound
        }
        let reservedNames = statusMonitor.statusMap.values.compactMap { $0.runtimeConfigPath }.map {
            URL(fileURLWithPath: $0).deletingPathExtension().lastPathComponent
        }
        let copy = try TunnelDuplicationService(configStorage: configStorage).duplicate(
            source, existingTunnels: tunnels, reservedConfigNames: reservedNames
        )
        tunnels.append(copy)
        savePersonalTunnelsOnly()
        updateWarnings()
        log.info("Duplicated tunnel: \(source.name) -> \(copy.name)")
        return copy
    }

    func importConfig(from url: URL) async throws {
        log.info("Importing config: \(url.lastPathComponent)")
        let parsed = try parser.parse(contentsOf: url)
        guard parsed.isValid else {
            throw ConfigManagementError.invalidConfiguration(parsed.validationErrors)
        }
        let savedURL = try configStorage.importConfig(from: url)

        // The saved file may carry a shortened interface-safe name; the user keeps the full one.
        let name = ConfigStorageService.displayName(
            for: url.deletingPathExtension().lastPathComponent
        )
        var tunnel = Tunnel(name: name, configPath: savedURL.path)
        tunnel.address = parsed.address
        tunnel.allowedIPs = parsed.allowedIPs
        tunnel.dns = parsed.dns
        tunnel.endpoint = parsed.endpoint
        tunnel.publicKey = parsed.peerPublicKey
        tunnel.localPublicKey = parsed.privateKey.flatMap { WireGuardKey.publicKey(fromPrivateKey: $0) }
        tunnel.engine = TunnelEngine.resolve(preference: tunnel.enginePreference, usesAmneziaWG: parsed.usesAmneziaWG)

        try appendPersonalTunnel(tunnel)
        updateWarnings()
        log.info("Imported tunnel: \(name)")
    }

    func importManagedConfig(from url: URL) async throws {
        log.info("Importing managed config: \(url.lastPathComponent)")
        let parsed = try parser.parse(contentsOf: url)
        guard parsed.isValid else {
            throw ConfigManagementError.invalidConfiguration(parsed.validationErrors)
        }
        let contents = try Data(contentsOf: url, options: .mappedIfSafe)
        try await commandService.installManagedTunnel(
            name: url.deletingPathExtension().lastPathComponent,
            contents: contents
        )
        await loadManagedTunnels()
        updateWarnings()
        log.info("Imported managed tunnel: \(url.lastPathComponent)")
    }

    func makeTunnelShared(_ tunnel: Tunnel) async throws {
        guard !isTunnelBusy(tunnel.id) else { throw InventoryError.staleOperation }
        guard let liveTunnel = tunnels.first(where: { $0.id == tunnel.id }),
              liveTunnel.scope == .personal else { return }
        guard !liveTunnel.isActive else {
            throw CommandError.managedTunnelFailed("Disconnect this tunnel before making it shared")
        }
        guard liveTunnel.inventoryCommand == nil else {
            throw InventoryError.operation("Disable the personal inventory command before making this tunnel shared")
        }
        let configURL = URL(fileURLWithPath: liveTunnel.configPath)
        let contents = try Data(contentsOf: configURL, options: .mappedIfSafe)
        try await commandService.installManagedTunnel(name: liveTunnel.name, contents: contents)
        let updatedTunnels = tunnels.filter { $0.id != liveTunnel.id }
        do { try persistPersonalTunnels(updatedTunnels) }
        catch {
            // The helper has already exposed the shared copy to other users.
            // Preserve both copies rather than deleting a possibly live shared tunnel.
            await loadManagedTunnels()
            throw CommandError.managedTunnelFailed("The shared copy was created, but the personal tunnel could not be removed from saved metadata. Both copies were kept: \(error.localizedDescription)")
        }
        tunnels = updatedTunnels
        try? configStorage.deleteConfig(at: configURL)
        await loadManagedTunnels()
        updateWarnings()
        log.info("Made tunnel shared for all users: \(liveTunnel.name)")
    }

    func createTunnel(name: String, configContent: String) async throws {
        let parsed = parser.parse(string: configContent)
        guard parsed.isValid else {
            throw ConfigManagementError.invalidConfiguration(parsed.validationErrors)
        }
        let savedURL = try configStorage.saveConfig(name: name, content: configContent)

        let storedName = ConfigStorageService.displayName(for: name)
        var tunnel = Tunnel(name: storedName, configPath: savedURL.path)
        tunnel.address = parsed.address
        tunnel.allowedIPs = parsed.allowedIPs
        tunnel.dns = parsed.dns
        tunnel.endpoint = parsed.endpoint
        tunnel.publicKey = parsed.peerPublicKey
        tunnel.localPublicKey = parsed.privateKey.flatMap { WireGuardKey.publicKey(fromPrivateKey: $0) }
        tunnel.engine = TunnelEngine.resolve(preference: tunnel.enginePreference, usesAmneziaWG: parsed.usesAmneziaWG)

        try appendPersonalTunnel(tunnel)
        log.info("Created tunnel: \(storedName)")
    }

    func readManagedConfig(id: UUID) async throws -> Data {
        guard currentUserIsAdministrator else {
            throw CommandError.managedTunnelFailed("Only an administrator can edit a shared tunnel.")
        }
        return try await commandService.readManagedConfig(id: id)
    }

    func updateTunnel(_ tunnel: Tunnel, name: String, configContent: String) async throws {
        guard !isTunnelBusy(tunnel.id) else { throw InventoryError.staleOperation }
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return }
        let liveTunnel = tunnels[index]
        guard liveTunnel.inventoryCommand == nil else {
            throw InventoryError.operation("Disable inventory protection before editing this tunnel's configuration")
        }
        let parsed = parser.parse(string: configContent)
        guard parsed.isValid else {
            throw ConfigManagementError.invalidConfiguration(parsed.validationErrors)
        }

        if liveTunnel.scope == .managed {
            guard currentUserIsAdministrator else {
                throw CommandError.managedTunnelFailed("Only an administrator can edit a shared tunnel.")
            }
            try await commandService.updateManagedTunnel(
                id: liveTunnel.id,
                name: name,
                contents: configContent.data(using: .utf8),
                policy: liveTunnel.managedPolicy ?? ManagedTunnelPolicy(),
                autoConnectRule: liveTunnel.autoConnectRule
            )
            await loadManagedTunnels()
            updateWarnings()
            log.info("Updated shared tunnel: \(name)")
            return
        }

        let name = ConfigStorageService.displayName(for: name)
        let isSameConfig = name == liveTunnel.name
        let oldURL = URL(fileURLWithPath: liveTunnel.configPath)
        let oldContents = try configStorage.readConfig(at: oldURL)
        let savedURL = try configStorage.saveConfig(
            name: name,
            content: configContent,
            replacingExisting: isSameConfig
        )
        var updatedTunnels = tunnels
        updatedTunnels[index].name = name
        updatedTunnels[index].configPath = savedURL.path
        updatedTunnels[index].address = parsed.address
        updatedTunnels[index].allowedIPs = parsed.allowedIPs
        updatedTunnels[index].dns = parsed.dns
        updatedTunnels[index].endpoint = parsed.endpoint
        updatedTunnels[index].publicKey = parsed.peerPublicKey
        updatedTunnels[index].localPublicKey = parsed.privateKey.flatMap { WireGuardKey.publicKey(fromPrivateKey: $0) }
        updatedTunnels[index].engine = TunnelEngine.resolve(preference: updatedTunnels[index].enginePreference,
                                                            usesAmneziaWG: parsed.usesAmneziaWG)
        updatedTunnels[index].updatedAt = Date()
        do {
            try persistPersonalTunnels(updatedTunnels)
        } catch {
            if savedURL == oldURL {
                do {
                    try oldContents.write(to: oldURL, atomically: true, encoding: .utf8)
                    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: oldURL.path)
                } catch {
                    reportStorageIssue("Unable to restore the original config after a metadata save failure: \(error.localizedDescription)")
                }
            } else {
                try? configStorage.deleteConfig(at: savedURL)
            }
            throw error
        }
        tunnels = updatedTunnels
        if savedURL != oldURL { try? configStorage.deleteConfig(at: oldURL) }
        updateWarnings()
        log.info("Updated tunnel: \(name)")
    }

    func deleteTunnel(_ tunnel: Tunnel) {
        guard let liveTunnel = tunnels.first(where: { $0.id == tunnel.id }) else { return }
        guard liveTunnel.scope == .personal else { return }
        guard !liveTunnel.isActive, !isTunnelBusy(liveTunnel.id) else {
            errorMessage = "Disconnect \(liveTunnel.name) before deleting it."
            return
        }
        guard liveTunnel.inventoryCommand == nil else {
            errorMessage = "Disable inventory protection before deleting this tunnel."
            return
        }
        let updatedTunnels = tunnels.filter { $0.id != tunnel.id }
        do { try persistPersonalTunnels(updatedTunnels) }
        catch {
            reportStorageIssue("Unable to delete saved tunnel: \(error.localizedDescription)")
            return
        }
        tunnels = updatedTunnels
        monitor.forget(tunnelID: liveTunnel.id)
        try? configStorage.deleteConfig(at: URL(fileURLWithPath: liveTunnel.configPath))
        // A chain without one of its legs only keeps the other from joining a new one.
        let remaining = hopChains.filter { $0.hopTunnelID != liveTunnel.id && $0.exitTunnelID != liveTunnel.id }
        if remaining.count != hopChains.count { saveHopChains(remaining) }
        updateWarnings()
        log.info("Deleted tunnel: \(liveTunnel.name)")
    }

    func deleteManagedTunnel(_ tunnel: Tunnel) async {
        guard tunnel.scope == .managed else { return }
        do {
            try await commandService.deleteManagedTunnel(id: tunnel.id)
            tunnels.removeAll { $0.id == tunnel.id }
            monitor.forget(tunnelID: tunnel.id)
            updateWarnings()
            log.info("Deleted managed tunnel: \(tunnel.name)")
        } catch {
            errorMessage = error.localizedDescription
            log.error("Failed to delete managed tunnel \(tunnel.name): \(error.localizedDescription)")
        }
    }

    func replaceManagedConfig(_ tunnel: Tunnel, with url: URL) async throws {
        guard let liveTunnel = tunnels.first(where: { $0.id == tunnel.id }),
              liveTunnel.scope == .managed else { return }
        let parsed = try parser.parse(contentsOf: url)
        guard parsed.isValid else {
            throw ConfigManagementError.invalidConfiguration(parsed.validationErrors)
        }
        let contents = try Data(contentsOf: url, options: .mappedIfSafe)
        try await commandService.updateManagedTunnel(
            id: liveTunnel.id,
            name: url.deletingPathExtension().lastPathComponent,
            contents: contents,
            policy: liveTunnel.managedPolicy ?? ManagedTunnelPolicy(),
            autoConnectRule: liveTunnel.autoConnectRule
        )
        await loadManagedTunnels()
        updateWarnings()
        log.info("Replaced managed tunnel config: \(liveTunnel.name)")
    }

    func connectedUsers(for tunnel: Tunnel) async throws -> [ManagedTunnelUserSession] {
        guard tunnel.scope == .managed else { return [] }
        return try await commandService.listManagedTunnelUsers(id: tunnel.id)
    }

    func toggleFavorite(_ tunnel: Tunnel) {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return }
        guard tunnels[index].scope == .personal else { return }
        tunnels[index].isFavorite.toggle()
        savePersonalTunnelsOnly()
    }

    /// Chooses the engine for a personal tunnel: nil lets the config decide. Returns a message when
    /// the choice cannot be applied, nil when it was.
    func setEnginePreference(_ preference: TunnelEngine?, for tunnel: Tunnel) -> String? {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }), tunnels[index].scope == .personal else {
            return "Only your own tunnels can change engine."
        }
        guard !tunnels[index].isActive, !isTunnelBusy(tunnel.id) else {
            return "Disconnect \(tunnels[index].name) before changing its engine."
        }
        let usesAmneziaWG: Bool
        do {
            usesAmneziaWG = try parser.parse(contentsOf: URL(fileURLWithPath: tunnels[index].configPath)).usesAmneziaWG
        } catch {
            return "The configuration could not be read: \(error.localizedDescription)"
        }
        if preference == .wireGuard, usesAmneziaWG {
            return "This configuration has AmneziaWG parameters, which WireGuard cannot read. Remove them in the Advanced Editor first."
        }
        tunnels[index].enginePreference = preference
        tunnels[index].engine = TunnelEngine.resolve(preference: preference, usesAmneziaWG: usesAmneziaWG)
        tunnels[index].updatedAt = Date()
        savePersonalTunnelsOnly()
        log.info("Engine for \(tunnels[index].name): \(tunnels[index].engine.displayName) (\(preference == nil ? "automatic" : "chosen"))")
        return nil
    }

    /// Sets the user-chosen speed-test URL. Pass nil/empty to disable the throughput
    /// probe — there is no built-in default host.
    func updateSpeedTestURL(for tunnel: Tunnel, url: String?) {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return }
        guard tunnels[index].scope == .personal else { return }
        tunnels[index].speedTestURL = (url?.isEmpty ?? true) ? nil : url
        tunnels[index].updatedAt = Date()
        savePersonalTunnelsOnly()
    }

    // MARK: - Status

    @discardableResult
    func refreshStatus(reportError: Bool = true) async -> Bool {
        let previouslyActiveInventory = Set(tunnels.filter { $0.isActive && $0.inventoryCommand != nil }.map(\.id))
        // Only a tunnel already up and idle before the status is requested can be seen to drop:
        // at launch, or with a status older than a connect, its absence proves nothing.
        let settled = isInitialized && !isLoading && !isShuttingDown
            ? Set(tunnels.filter { $0.isActive && !isTunnelBusy($0.id) }.map(\.id)) : []
        var dropped: [Tunnel] = []
        let started = ProcessInfo.processInfo.systemUptime
        guard await statusMonitor.refresh() else {
            let detail = statusMonitor.lastErrorDescription ?? "Unknown status error"
            await reportStatusFailure(startedAt: started)
            guard reportError else {
                statusFailureReported = true
                log.info("Status refresh waiting for helper: \(detail); preserving last known tunnel state")
                return false
            }

            let message = "Unable to refresh tunnel status: \(detail)"
            if !statusFailureReported {
                statusFailureReported = true
                errorMessage = message
                log.warning("\(message); preserving last known tunnel state")
            }
            return false
        }
        statusFailureReported = false
        clearStatusFailure()
        let showRawOutput = UserDefaults.standard.bool(forKey: LogService.showRawOutputPreferenceKey)
        if showRawOutput {
            log.rawOutput("wg show all dump:\n\(statusMonitor.lastRawOutput)")
        }
        // Update tunnel isActive based on wg show output.
        // On macOS with wireguard-go, wg show reports the kernel utun name (e.g. utun4),
        // not the config name (e.g. FMDigitech). Match by name first, then fall back to
        // peer public key, and record the real utun name for future polls.
        //
        // utun numbers aren't stable across a stop/start cycle — the kernel can hand
        // a previously-learned name to a *different* tunnel the next time interfaces
        // come up (most likely when several tunnels restart concurrently, e.g. after
        // sleep). So a name match is only trusted once we've confirmed the interface's
        // peer key still belongs to this tunnel; otherwise fall back to searching by
        // peer key, which is what actually identifies the tunnel.
        //
        // Peer public key alone isn't always unique, though: a server operator can
        // reuse the same WireGuard keypair across multiple listening ports to serve
        // distinct configs (e.g. "Endpoint = x.x.x.x:443" and "x.x.x.x:4443" for two
        // different tunnels). When a candidate match's live endpoint port doesn't
        // agree with this tunnel's own configured port, it belongs to that other
        // tunnel, not this one.
        var updatedTunnels = tunnels
        let matched = InterfaceMatcher.assign(
            updatedTunnels.map {
                InterfaceMatcher.Candidate(
                    peerPublicKey: $0.publicKey,
                    localPublicKey: $0.localPublicKey,
                    endpoint: $0.endpoint,
                    interfaceHint: $0.interfaceName
                        ?? URL(fileURLWithPath: $0.configPath).deletingPathExtension().lastPathComponent,
                    configName: URL(fileURLWithPath: $0.configPath).deletingPathExtension().lastPathComponent
                )
            },
            statuses: statusMonitor.statusMap
        )

        for index in updatedTunnels.indices {
            let status = matched[index]

            if let status = status {
                // A snapshot during setup can still show the old interface.
                // Only a completed operation or a later poll confirms recovery.
                if !connectingTunnels.contains(updatedTunnels[index].id),
                   connectionFeedback.issues[updatedTunnels[index].id] != nil {
                    connectionFeedback.connected(updatedTunnels[index].id)
                }
                if !updatedTunnels[index].isActive || updatedTunnels[index].interfaceName != status.interfaceName {
                    log.info("Status \(updatedTunnels[index].name): matched \(status.interfaceName), runtime config=\(status.runtimeConfigPath.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "unresolved")")
                }
                updatedTunnels[index].isActive = true
                // Learn and persist the real kernel interface name (utun*)
                updatedTunnels[index].interfaceName = status.interfaceName
                // The live config can outlast a rename or deletion of the user's
                // profile. Use wg-quick's original file for down and reconnect;
                // an unresolved alias must not erase the path recorded at connect.
                if let runtimePath = status.runtimeConfigPath {
                    if updatedTunnels[index].runtimeConfigPath != runtimePath {
                        log.info("Resolved runtime configuration for \(updatedTunnels[index].name): \(URL(fileURLWithPath: runtimePath).lastPathComponent) (\(status.interfaceName))")
                    }
                    updatedTunnels[index].runtimeConfigPath = runtimePath
                }
                if let peer = status.peers.first {
                    updatedTunnels[index].lastHandshake = peer.lastHandshake
                    updatedTunnels[index].rxBytes = peer.rxBytes
                    updatedTunnels[index].txBytes = peer.txBytes
                    if !peer.allowedIPs.isEmpty {
                        updatedTunnels[index].allowedIPs = peer.allowedIPs
                    }
                    if let ep = peer.endpoint {
                        updatedTunnels[index].endpoint = ep
                    }
                    recordTrafficSample(
                        tunnelId: updatedTunnels[index].id,
                        rx: peer.rxBytes,
                        tx: peer.txBytes
                    )
                }
            } else {
                // Not in wg show → not active
                if updatedTunnels[index].isActive {
                    let id = updatedTunnels[index].id
                    if connectionFeedback.vanished(id, wasSettled: settled.contains(id), isBusy: isTunnelBusy(id)) {
                        dropped.append(updatedTunnels[index])
                    }
                    log.info("Status \(updatedTunnels[index].name): interface no longer present in the helper snapshot")
                    updatedTunnels[index].isActive = false
                    updatedTunnels[index].lastHandshake = nil
                    updatedTunnels[index].rxBytes = 0
                    updatedTunnels[index].txBytes = 0
                    // Kill switch stays armed here deliberately — an unexpected drop
                    // is exactly what it exists to keep blocking through.
                    if killSwitchArmedTunnelIDs.contains(updatedTunnels[index].id) {
                        let name = updatedTunnels[index].name
                        log.warning("Kill switch engaged: \(name) dropped unexpectedly, blocking traffic")
                    }
                }
            }
        }
        let runningChains = HopChain.running(hopChains, active: activeTunnelIDs)
        if updatedTunnels != tunnels {
            tunnels = updatedTunnels
        }
        // A restart checks its own chains once the hops are back.
        if !isRestartingActiveTunnelInterfaces {
            await stopOrphanedExits(runningChains.filter { !connectingTunnels.contains($0.hopTunnelID) })
        }
        for tunnel in tunnels where !tunnel.isActive && previouslyActiveInventory.contains(tunnel.id) {
            do { try await protectInventory(tunnel) }
            catch { inventoryErrors[tunnel.id] = error.localizedDescription }
        }
        updateWarnings()
        // A tunnel that dropped (or came back) outside our control must not leave its
        // domain-scoped resolvers pointing at an unreachable DNS server.
        await syncSplitDNSState()
        for tunnel in dropped {
            await reportDrop(tunnel, message: killSwitchArmedTunnelIDs.contains(tunnel.id)
                ? "Disconnected unexpectedly. The kill switch is blocking traffic."
                : "Disconnected unexpectedly. Traffic is no longer going through this tunnel.")
        }
        return true
    }

    /// The tunnels keep running and nothing is restarted: on a Mac this slow a reconnect can
    /// fail and leave the tunnel down.
    private func reportStatusFailure(startedAt: TimeInterval) async {
        let active = tunnels.filter(\.isActive).map(\.name)
        guard !active.isEmpty,
              connectionFeedback.statusCheckFailed(startedAt: startedAt, now: ProcessInfo.processInfo.systemUptime) else { return }
        let names = active.joined(separator: ", ")
        log.warning("Tunnel status unavailable for a minute: \(names) shown as status unavailable")
        try? await notificationService.postNetworkAlert(
            title: "Tunnel Status Unavailable",
            body: "WireTunnels can't check \(names). If sites don't load, disconnect and connect again.")
    }

    private func clearStatusFailure() {
        // Published: written only when there is something to clear, not at every poll.
        guard connectionFeedback.statusFailingSince != nil else { return }
        if connectionFeedback.statusUnavailable { log.info("Tunnel status available again") }
        connectionFeedback.clearStatusFailure()
    }

    func startPolling(interval: TimeInterval = 2.0) {
        guard !isShuttingDown else { return }
        pollingTask?.cancel()
        var tick = 0
        // Refresh the shared managed-tunnel list roughly every 10s so policy/on-demand
        // changes made by an administrator reach other users' already-running sessions.
        let managedRefreshEveryNTicks = max(1, Int(10.0 / interval))
        // Endpoint DNS re-resolution is a DNS lookup per active tunnel, so it runs far
        // less often than the status poll — roughly once a minute is enough to catch a
        // DDNS change without hammering a resolver.
        let endpointRecheckEveryNTicks = max(1, Int(60.0 / interval))
        pollingTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
                guard !Task.isCancelled else { break }
                guard let self else { continue }
                guard !self.isShuttingDown else { break }
                guard !self.isLoading else { continue }
                self.pollingInProgress = true
                defer { self.pollingInProgress = false }
                if self.needsSetup {
                    await self.refreshHelperRegistrationStatus()
                    continue
                }
                if self.hasActiveTunnels {
                    await self.refreshStatus(reportError: false)
                    await self.recoverUnresponsiveTunnels()
                } else {
                    self.clearStatusFailure()
                }
                tick += 1
                if tick % managedRefreshEveryNTicks == 0 {
                    if await self.loadManagedTunnels() {
                        await self.reconcileManagedKillSwitch()
                    }
                }
                if self.hasActiveTunnels && tick % endpointRecheckEveryNTicks == 0 {
                    await self.checkEndpointReResolution()
                }
            }
        }
    }

    func stopPolling() {
        pollingTask?.cancel()
        pollingTask = nil
    }

    // MARK: - Reconnect

    /// A chain restarts as a whole: the exit's route depends on the hop's interface.
    private func restartGroup(of tunnel: Tunnel) -> Set<UUID> {
        if let chain = activeOrBusyChain(containing: tunnel.id) { return [chain.hopTunnelID, chain.exitTunnelID] }
        return [tunnel.id]
    }

    func canReconnect(_ tunnel: Tunnel) -> Bool {
        guard canConnectTunnels, !isRestartingActiveTunnelInterfaces else { return false }
        let group = restartGroup(of: tunnel)
        let members = tunnels.filter { group.contains($0.id) }
        return !members.isEmpty && members.allSatisfy { member in
            member.isActive && !isTunnelBusy(member.id)
                && !(member.scope == .managed && (member.managedPolicy?.usersCanDisconnect == false
                                                  || member.managedPolicy?.usersCanConnect == false))
        }
    }

    /// Stops and starts a connected tunnel, keeping its kill switch, routes and chain.
    func reconnectTunnel(_ tunnel: Tunnel) async {
        guard canReconnect(tunnel) else { return }
        log.info("Reconnect requested for \(tunnel.name)")
        await restartActiveTunnelInterfaces(onlyTunnelIDs: restartGroup(of: tunnel), cause: .user)
    }

    /// On unless the user turns it off in Settings: a dead tunnel that reads "connected" also takes
    /// down the DNS that goes through it.
    private func recoverUnresponsiveTunnels() async {
        guard UserDefaults.standard.object(forKey: Self.autoRecoveryKey) as? Bool ?? true else {
            recovery = TunnelRecovery()
            return
        }
        let online = !networkMonitor.physicalAddresses.isEmpty
        var restarts: Set<UUID> = []
        for tunnel in tunnels where !isTunnelBusy(tunnel.id) {
            let reading = TunnelRecovery.Reading(id: tunnel.id, isActive: tunnel.isActive, connectedAt: tunnel.connectedAt,
                                                 lastHandshake: tunnel.lastHandshake, rx: tunnel.rxBytes, tx: tunnel.txBytes)
            switch recovery.observe(reading, online: online, now: Date()) {
            case .none:
                continue
            case .restart(let attempt):
                guard canReconnect(tunnel) else { continue }
                let detail = "Reconnecting, attempt \(attempt) of \(TunnelRecovery.waits.count)."
                log.warning("\(tunnel.name) stopped answering. \(detail)")
                network.record([NetworkEvent(time: Date(), kind: .recovery,
                                             title: "\(tunnel.name) stopped answering", detail: detail)])
                restarts.formUnion(restartGroup(of: tunnel))
            case .giveUp:
                let message = "Still no answer after \(TunnelRecovery.waits.count) reconnections. Check the server or the network."
                log.warning("\(tunnel.name): \(message)")
                monitor.recordError(tunnel, message: message)
                try? await notificationService.postError(tunnelName: tunnel.name, message: message)
            }
        }
        if !restarts.isEmpty { await restartActiveTunnelInterfaces(onlyTunnelIDs: restarts, cause: .recovery) }
    }

    /// A chain is shown as on while either leg is up.
    func isChainActive(_ chain: HopChain) -> Bool {
        tunnels.contains { ($0.id == chain.hopTunnelID || $0.id == chain.exitTunnelID) && $0.isActive }
    }

    func isChainBusy(_ chain: HopChain) -> Bool {
        connectingChains.contains(chain.id) || isTunnelBusy(chain.hopTunnelID) || isTunnelBusy(chain.exitTunnelID)
    }

    // MARK: - Connection Test

    /// On-demand latency check against the tunnel's own configured peer endpoint
    /// (data the user already owns — no third-party host involved). If the user has
    /// set `speedTestURL` (never a built-in default), also runs a throughput probe
    /// against that user-chosen URL.
    func testConnection(for tunnel: Tunnel) async -> ConnectionTestResult {
        guard let endpoint = tunnel.endpoint, let parsed = Self.parseEndpoint(endpoint) else {
            return .unknownEndpoint
        }
        let samples = await Task.detached {
            PingService.measureLatency(host: parsed.host)
        }.value
        guard !samples.isEmpty else { return .unreachable }
        let average = samples.reduce(0, +) / Double(samples.count)

        var throughputMbps: Double?
        if let urlString = tunnel.speedTestURL, !urlString.isEmpty, let url = URL(string: urlString) {
            throughputMbps = await Task.detached {
                await ThroughputProbeService.measureThroughput(url: url)
            }.value
        }
        return .success(averageMs: average, throughputMbps: throughputMbps)
    }

    // MARK: - Auto-Connect

    private func evaluateNetworkRulesWhenIdle() async {
        // A manual connect, wake restart or disconnect may already be running.
        // Keep the event queued until rules can act on its confirmed result.
        while !connectingTunnels.isEmpty || !disconnectingTunnels.isEmpty
                || !connectingChains.isEmpty || isRestartingActiveTunnelInterfaces {
            guard !Task.isCancelled, !isShuttingDown else { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        guard !Task.isCancelled, !isShuttingDown else { return }
        await handleNetworkChange()
    }

    func handleNetworkChange() async {
        guard !isShuttingDown, !isLoading, !needsSetup else { return }

        for tunnel in tunnels {
            guard !isShuttingDown else { return }
            guard tunnel.autoConnectRule.enabled else { continue }
            // A chain member's own auto-connect rule always governs just that one
            // tunnel — it never cascades into bringing up (or tearing down) the
            // whole chain. Multi-hop chains are connected/disconnected as a unit
            // only through the explicit controls in HopChainView.
            // Disconnect takes priority: a network that matches both halves
            // (e.g. "any Wi-Fi" for connect and a specific SSID for disconnect)
            // should not connect.
            if networkMonitor.matchesDisconnect(tunnel) {
                if tunnel.isActive {
                    log.info("Auto-disconnect rule triggered for \(tunnel.name)")
                    if await disconnectTunnel(tunnel, isAutoDisconnect: true) {
                        networkMonitor.markAutoDisconnected(tunnel.id)
                    }
                }
            } else if networkMonitor.matchesConnect(tunnel) {
                if !tunnel.isActive && !networkMonitor.isSuppressed(tunnel.id) && !connectingTunnels.contains(tunnel.id) {
                    log.info("Auto-connect rule triggered for \(tunnel.name)")
                    networkMonitor.markAutoConnected(tunnel.id)
                    await connectTunnel(tunnel, isAutoConnect: true)
                }
            } else {
                // Network no longer matches either half — clear suppression so it reconnects next time
                networkMonitor.clearSuppression(tunnel.id)
                if tunnel.isActive && networkMonitor.wasAutoConnected(tunnel.id) {
                    log.info("Auto-disconnect triggered for \(tunnel.name)")
                    if await disconnectTunnel(tunnel, isAutoDisconnect: true) {
                        networkMonitor.markAutoDisconnected(tunnel.id)
                    }
                }
            }
        }
        await networkProfiles.evaluate()
    }

    /// Restarts every active tunnel's interface after the system wakes from sleep,
    /// then re-evaluates on-demand rules.
    /// A tunnel that reads "connected" in the UI can be dead in practice — the
    /// underlying UDP socket and any dynamic-DNS-resolved peer endpoint can go
    /// stale across sleep, silently dropping traffic until wg-quick is rerun.
    func handleSystemWake() async {
        guard !isShuttingDown, !isLoading, !needsSetup else { return }
        // Network interfaces aren't back immediately on wake; give them a moment
        // to settle before rebuilding tunnel interfaces on top of them.
        try? await Task.sleep(nanoseconds: 2_000_000_000)
        guard !isShuttingDown, !isLoading, !needsSetup else { return }

        if tunnels.contains(where: { $0.isActive }) {
            log.info("System wake: reconnecting active tunnel(s)")
            await restartActiveTunnelInterfaces()
            log.info("System wake: reconnect pass complete")
        }

        // On-demand rules also need to run here: if the machine wakes on the same
        // Wi-Fi network it slept on, NWPathMonitor may never fire a fresh path
        // update (no interface change to report), so this is the only place that
        // would otherwise catch a tunnel that should auto-connect/disconnect now.
        await handleNetworkChange()
    }

    /// Called when the primary interface's own IP address changes without an
    /// interface/SSID switch (a DHCP lease renewal). `handleNetworkChange()` alone
    /// doesn't cover this: it only re-evaluates On-Demand connect/disconnect rules,
    /// which don't fire when the matched network hasn't actually changed. Left
    /// alone, an already-active tunnel's WireGuard socket stays bound to the old
    /// local address and silently stops passing traffic — exactly the "tunnel
    /// shows connected but errors until I manually reconnect" symptom this fixes.
    func handleLocalAddressChange() async {
        guard !isShuttingDown, !isLoading, !needsSetup else { return }
        guard tunnels.contains(where: { $0.isActive }) else { return }
        log.info("Local IP address renewed: reconnecting active tunnel(s)")
        await restartActiveTunnelInterfaces()
        log.info("Local IP address change: reconnect pass complete")
    }

    /// Restarts currently-active tunnels' interfaces and re-derives the
    /// kill-switch/exclusion-route/hop-chain state that depends on an interface
    /// name or the default gateway — both of which can change out from under an
    /// active tunnel across a system wake, a DHCP lease renewal, or a peer's DDNS
    /// record changing.
    ///
    /// `onlyTunnelIDs`, when given, scopes the restart to those tunnels instead of
    /// every active one. A system wake or a local IP renewal is a genuinely global
    /// network event, so every active tunnel is plausibly affected — but a single
    /// peer's DNS record changing only affects tunnels connected to that peer, and
    /// bouncing unrelated tunnels for it would be a needless connectivity blip
    /// (including tripping their kill switch for no reason).
    private func restartActiveTunnelInterfaces(onlyTunnelIDs: Set<UUID>? = nil, cause: RestartCause = .system) async {
        guard !isShuttingDown, !isRestartingActiveTunnelInterfaces else { return }
        isRestartingActiveTunnelInterfaces = true
        defer { isRestartingActiveTunnelInterfaces = false }

        func isInScope(_ id: UUID) -> Bool { onlyTunnelIDs?.contains(id) ?? true }

        let activeTunnels = tunnels.filter { $0.isActive && isInScope($0.id) }
        guard !activeTunnels.isEmpty else { return }

        let running = HopChain.running(hopChains, active: activeTunnelIDs)
        let phases = HopChain.restartPhases(activeTunnels.map(\.id), running: running)
        func restart(_ ids: [UUID]) async {
            await withTaskGroup(of: Void.self) { group in
                for tunnel in activeTunnels where ids.contains(tunnel.id) {
                    group.addTask { [weak self] in
                        await self?.reconnectAfterWake(tunnel, cause: cause)
                    }
                }
            }
        }
        if !phases.first.isEmpty {
            await restart(phases.first)
            await refreshStatus(reportError: false)
            await stopOrphanedExits(running)
            // The route first, so that the exit's first packets already go through the hop.
            for chain in running { await reconnectHopChainAfterWake(chain) }
        }
        await restart(phases.then)

        await refreshStatus(reportError: false)
        // Re-arm (idempotent) any kill-switch tunnel that's active again — the
        // interface name/endpoint may have changed across the reconnect.
        for tunnel in tunnels where tunnel.isActive && tunnel.isKillSwitchEnabled && isInScope(tunnel.id) {
            await armKillSwitch(for: tunnel)
        }
        for tunnel in tunnels where tunnel.isActive && tunnel.inventoryCommand != nil && isInScope(tunnel.id) {
            do {
                try await protectInventory(tunnel)
                try await applyCachedInventory(tunnel)
                Task { await self.refreshInventory(for: tunnel) }
            } catch { inventoryErrors[tunnel.id] = error.localizedDescription }
        }
        // Re-derive exclusion routes too — the default gateway/interface can
        // change across the restart just like the kill switch's interface/endpoint.
        for tunnel in tunnels where tunnel.isActive && !tunnel.excludedRoutes.isEmpty && isInScope(tunnel.id) {
            await syncExcludedRoutes(for: tunnel)
        }
        // An app-split tunnel's routes and its proxy rules name the interface too.
        for tunnel in tunnels where tunnel.isActive && !tunnel.splitApps.isEmpty && isInScope(tunnel.id) {
            await syncAppSplitRoutes(for: tunnel)
        }
        if activeTunnels.contains(where: { !$0.splitApps.isEmpty }) { Task { await refreshAppSplitProxy() } }
        // Same reasoning for hop chains — each leg's interfaceName can change
        // across the restart above, so the host route needs re-deriving too. Left
        // unscoped: a chain's two tunnel IDs aren't worth cross-referencing against
        // onlyTunnelIDs here, and re-syncing an unaffected chain's route is a cheap,
        // idempotent no-op rather than a real interface bounce.
        for chain in hopChains where chain.isEnabled {
            await reconnectHopChainAfterWake(chain)
        }
        await stopOrphanedExits(running)
        await checkIPFamilyRoutes()
        // Retry any rule action deferred while this restart was busy.
        await handleNetworkChange()
    }

    /// Re-resolves each active tunnel's configured `Endpoint` hostname and
    /// restarts any tunnel whose currently-live endpoint (frozen in the kernel
    /// interface since connect, as reported by `wg show` into `tunnel.endpoint`)
    /// no longer matches a fresh lookup. This is the server-side mirror of
    /// `handleLocalAddressChange()` above: wg-quick only resolves `Endpoint =`
    /// once at connect time, so a peer behind DDNS/dynamic DNS whose public IP
    /// changes while the tunnel is still "connected" goes silently dead — the
    /// kernel interface keeps sending to the stale address — until reconnected.
    /// A literal-IP endpoint always re-resolves to itself, so static-IP tunnels
    /// never trigger a restart here.
    private func checkEndpointReResolution() async {
        guard !isShuttingDown, !isLoading, !needsSetup else { return }

        var changedTunnelIDs: Set<UUID> = []
        for tunnel in tunnels where tunnel.isActive {
            guard let liveEndpoint = tunnel.endpoint,
                  let liveHost = Self.parseEndpoint(liveEndpoint)?.host else { continue }
            let configPath = tunnel.runtimeConfigPath ?? tunnel.configPath
            guard let configuredEndpoint = (try? parser.parse(contentsOf: URL(fileURLWithPath: configPath)))?.endpoint,
                  let configuredHost = Self.parseEndpoint(configuredEndpoint)?.host else { continue }
            let resolved = await Task.detached {
                Self.resolveIPLiteral(configuredHost)
            }.value
            guard let freshlyResolved = resolved else { continue }
            if freshlyResolved != liveHost {
                log.info("Endpoint for \(tunnel.name) changed: \(liveHost) -> \(freshlyResolved) (host: \(configuredHost))")
                changedTunnelIDs.insert(tunnel.id)
            }
        }

        guard !changedTunnelIDs.isEmpty else { return }
        log.info("DDNS/endpoint address changed for \(changedTunnelIDs.count) tunnel(s); restarting")
        await restartActiveTunnelInterfaces(onlyTunnelIDs: changedTunnelIDs)
    }

    private func reconnectAfterWake(_ tunnel: Tunnel, cause: RestartCause = .system) async {
        guard canConnectTunnels else { return }
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return }
        let liveTunnel = tunnels[index]
        guard liveTunnel.isActive else { return }
        // Don't collide with a concurrent user-initiated connect/disconnect or an
        // auto-connect rule firing from the same wake event.
        guard !connectingTunnels.contains(liveTunnel.id), !disconnectingTunnels.contains(liveTunnel.id) else {
            log.info("Wake reconnect skipped for \(liveTunnel.name), already in progress")
            return
        }
        connectingTunnels.insert(liveTunnel.id)
        reconnectingTunnels.insert(liveTunnel.id)
        connectionFeedback.begin(liveTunnel.id, reconnecting: true)
        defer {
            connectingTunnels.remove(liveTunnel.id)
            reconnectingTunnels.remove(liveTunnel.id)
            connectionFeedback.finish(liveTunnel.id)
        }

        let configPath = liveTunnel.runtimeConfigPath ?? liveTunnel.configPath
        log.info("Wake reconnect: restarting \(liveTunnel.name)")
        do {
            if liveTunnel.inventoryCommand != nil { try await protectInventory(liveTunnel) }
            // While the interface still exists: later its name may belong to another tunnel.
            if !liveTunnel.splitApps.isEmpty {
                try? await commandService.syncRoutes(ownerId: liveTunnel.appSplitRouteOwner, entries: [])
            }
            try await commandService.stopTunnel(configPath: configPath)
            // The helper runs one start or stop at a time: let another tunnel's Disconnect go first.
            while !disconnectingTunnels.isEmpty, !stopRequests.contains(liveTunnel.id), !isShuttingDown, !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 50_000_000)
            }
            guard !isShuttingDown else { return }
            // Rules can't run while this restart is busy, so apply them here
            // instead of bringing back a tunnel the current network should stop.
            let current = tunnels.first(where: { $0.id == liveTunnel.id }) ?? liveTunnel
            if stopRequests.contains(current.id) {
                log.info("Wake reconnect: \(current.name) left disconnected, as requested")
                try await finalizeStoppedTunnel(current)
                stopRequests.remove(current.id)
                return
            }
            let usersCanDisconnect = current.scope != .managed || current.managedPolicy?.usersCanDisconnect != false
            // Chain legs stop only through the chain controls, as in disconnectTunnel.
            let isChainLeg = activeOrBusyChain(containing: current.id) != nil
            if cause != .user && usersCanDisconnect && !isChainLeg && (networkMonitor.matchesDisconnect(current)
                || (networkMonitor.wasAutoConnected(current.id) && current.autoConnectRule.connect.enabled
                    && !networkMonitor.matchesConnect(current))) {
                log.info("Network no longer permits automatic reconnection for \(current.name)")
                try await finalizeStoppedTunnel(current)
                networkMonitor.markAutoDisconnected(current.id)
                return
            }
            try await commandService.startTunnel(configPath: configPath)
            // The restart pass confirms all interfaces together once setup ends.
            // Keep feedback until that snapshot verifies this tunnel is present.
            connectionFeedback.completeConnection(liveTunnel.id, isActive: false)
            log.info("Wake reconnect: \(liveTunnel.name) restarted")
        } catch {
            log.error("Wake reconnect failed for \(liveTunnel.name): \(error.localizedDescription)")
            if let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) {
                tunnels[index].isActive = false
                tunnels[index].connectedAt = nil
                tunnels[index].runtimeConfigPath = nil
                tunnels[index].interfaceName = nil
                tunnels[index].lastHandshake = nil
                tunnels[index].rxBytes = 0
                tunnels[index].txBytes = 0
                tunnels[index].updatedAt = Date()
                trafficHistory.removeValue(forKey: liveTunnel.id)
                trafficSnapshots.removeValue(forKey: liveTunnel.id)
                savePersonalTunnelsOnly()
                updateWarnings()
            }
            // The waiting Disconnect tries its own stop and reports that result.
            guard !stopRequests.contains(liveTunnel.id) else { return }
            let lead = cause == .system ? "Lost connection after sleep" : "Could not reconnect"
            let message = killSwitchArmedTunnelIDs.contains(liveTunnel.id)
                ? "\(lead) - kill switch is blocking traffic until it reconnects."
                : "\(lead): \(error.localizedDescription)"
            await reportDrop(liveTunnel, message: message)
        }
    }

    /// Why active tunnels are being restarted: the system changed under them (wake, new address),
    /// the user asked, or they stopped answering.
    enum RestartCause {
        case system, user, recovery
    }

    @discardableResult
    func updateAutoConnectRule(for tunnel: Tunnel, rule: AutoConnectRule) -> Bool {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }),
              tunnels[index].scope == .personal else { return false }
        guard tunnels[index].autoConnectRule != rule else { return true }
        var updated = tunnels
        updated[index].autoConnectRule = rule
        updated[index].updatedAt = Date()
        do { try persistPersonalTunnels(updated) }
        catch {
            reportStorageIssue("Unable to save On-Demand settings: \(error.localizedDescription)")
            return false
        }
        tunnels = updated
        log.info("Auto-connect rule updated for \(tunnels[index].name): enabled=\(rule.enabled)")
        Task { await handleNetworkChange() }
        return true
    }

    /// Admin-only: pushes an on-demand rule to the shared store so it applies to every user of this managed tunnel.
    func updateManagedAutoConnectRule(for tunnel: Tunnel, rule: AutoConnectRule) async throws {
        guard let liveTunnel = tunnels.first(where: { $0.id == tunnel.id }), liveTunnel.scope == .managed else { return }
        guard currentUserIsAdministrator else {
            throw CommandError.managedTunnelFailed("Only an administrator can change on-demand settings for a shared tunnel.")
        }
        try await commandService.updateManagedTunnel(
            id: liveTunnel.id,
            name: liveTunnel.name,
            contents: nil,
            policy: liveTunnel.managedPolicy ?? ManagedTunnelPolicy(),
            autoConnectRule: rule
        )
        await loadManagedTunnels()
        updateWarnings()
        log.info("Auto-connect rule updated for shared tunnel \(liveTunnel.name): enabled=\(rule.enabled)")
        await handleNetworkChange()
    }

    /// Admin-only: sets whether non-admin users may connect and/or disconnect this shared tunnel.
    func updateManagedAccessPolicy(for tunnel: Tunnel, usersCanConnect: Bool, usersCanDisconnect: Bool) async throws {
        guard let liveTunnel = tunnels.first(where: { $0.id == tunnel.id }), liveTunnel.scope == .managed else { return }
        guard currentUserIsAdministrator else {
            throw CommandError.managedTunnelFailed("Only an administrator can change access permissions for a shared tunnel.")
        }
        var policy = liveTunnel.managedPolicy ?? ManagedTunnelPolicy()
        policy.usersCanConnect = usersCanConnect
        policy.usersCanDisconnect = usersCanDisconnect
        try await commandService.updateManagedTunnel(
            id: liveTunnel.id,
            name: liveTunnel.name,
            contents: nil,
            policy: policy,
            autoConnectRule: liveTunnel.autoConnectRule
        )
        await loadManagedTunnels()
        updateWarnings()
        log.info("Access policy updated for shared tunnel \(liveTunnel.name): usersCanConnect=\(usersCanConnect) usersCanDisconnect=\(usersCanDisconnect)")
    }

    // MARK: - System settings

    func loadSystemSettings() async {
        guard let settings = try? await commandService.systemSettings() else { return }
        systemSettings = settings
    }

    /// Admin-only: sets whether turning off "Launch at Login" requires administrator credentials on this Mac.
    func updateRequireAdminToDisableLaunchAtLogin(_ enabled: Bool) async throws {
        guard currentUserIsAdministrator else {
            throw CommandError.managedTunnelFailed("Only an administrator can change this setting.")
        }
        var settings = systemSettings
        settings.requireAdminToDisableLaunchAtLogin = enabled
        try await commandService.updateSystemSettings(settings)
        await loadSystemSettings()
        log.info("System setting updated: requireAdminToDisableLaunchAtLogin=\(enabled)")
    }

    /// Returns true when turning off "Launch at Login" may proceed: either no administrator
    /// requirement is set, or administrator credentials were just provided.
    func authorizeDisablingLaunchAtLogin() async -> Bool {
        await loadSystemSettings()
        guard systemSettings.requireAdminToDisableLaunchAtLogin else { return true }
        do {
            try commandService.authorizeAdministrator()
            return true
        } catch {
            log.info("Disabling Launch at Login was not authorized: \(error.localizedDescription)")
            return false
        }
    }

    // MARK: - Kill switch

    func updateKillSwitch(for tunnel: Tunnel, enabled: Bool) {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return }
        guard tunnels[index].scope == .personal else { return }
        guard !enabled || tunnels[index].splitApps.isEmpty else {
            errorMessage = "The kill switch cannot be used while this tunnel is limited to chosen apps."
            return
        }
        tunnels[index].killSwitchEnabled = enabled
        tunnels[index].updatedAt = Date()
        savePersonalTunnelsOnly()
        log.info("Kill switch updated for \(tunnels[index].name): enabled=\(enabled)")
        let liveTunnel = tunnels[index]
        Task { await applyKillSwitchToggle(for: liveTunnel, enabled: enabled) }
    }

    func updateIPFamilyLeakAcknowledgement(for tunnel: Tunnel, acknowledged: Bool) {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }), tunnels[index].scope == .personal else { return }
        tunnels[index].ipFamilyLeakWarningAcknowledged = acknowledged
        tunnels[index].updatedAt = Date()
        savePersonalTunnelsOnly()
        updateWarnings()
    }

    func ipFamilyLeakFixUnavailableReason(for tunnel: Tunnel, leak: IPFamilyLeak) -> IPFamilyLeakFix.UnavailableReason? {
        let chainBusy = chain(containing: tunnel.id).map { connectingChains.contains($0.id) } ?? false
        return IPFamilyLeakFix.unavailableReason(
            for: leak, dns: runningRouting[tunnel.id]?.dns ?? tunnel.dns, isManaged: tunnel.scope == .managed,
            hasInventory: tunnel.inventoryCommand != nil, isBusy: isTunnelBusy(tunnel.id) || chainBusy)
    }

    /// Adds a placeholder address so the leaking family goes into the tunnel and stops there,
    /// then reconnects so the change takes effect. Disconnect and connect report their own failures;
    /// both run as automatic so On-Demand state and notifications stay as they were.
    func fixIPFamilyLeak(for tunnel: Tunnel, leak: IPFamilyLeak) async {
        guard let live = tunnels.first(where: { $0.id == tunnel.id }),
              ipFamilyLeakFixUnavailableReason(for: live, leak: leak) == nil else { return }
        let family = leak.family
        do {
            let contents = try configStorage.readConfig(at: URL(fileURLWithPath: live.configPath))
            var generator = SystemRandomNumberGenerator()
            let placeholder = IPFamilyLeakFix.placeholderAddress(for: family, using: &generator)
            let fixed = IPFamilyLeakFix.apply(to: contents, family: family, placeholder: placeholder)
            // The saved file already has the address; a reconnect alone applies it.
            if fixed != contents {
                try await updateTunnel(live, name: live.name, configContent: fixed)
                log.info("Added placeholder \(family.displayName) address to \(live.name)")
            }
        } catch {
            let message = "Could not disable \(family.displayName) for \(live.name): \(error.localizedDescription)"
            log.error(message)
            errorMessage = message
            return
        }
        guard live.isActive else { return }
        if let chain = activeOrBusyChain(containing: live.id) {
            guard await disconnectHopChain(chain) else { return }
            await connectHopChain(chain)
        } else if let updated = tunnels.first(where: { $0.id == live.id }) {
            guard await disconnectTunnel(updated, isAutoDisconnect: true),
                  let current = tunnels.first(where: { $0.id == live.id }) else { return }
            await connectTunnel(current, isAutoConnect: true)
        }
    }

    /// Admin-only: pushes the kill switch flag to the shared store so it applies to every user of this managed tunnel.
    func updateManagedKillSwitch(for tunnel: Tunnel, enabled: Bool) async throws {
        guard let liveTunnel = tunnels.first(where: { $0.id == tunnel.id }), liveTunnel.scope == .managed else { return }
        guard currentUserIsAdministrator else {
            throw CommandError.managedTunnelFailed("Only an administrator can change the kill switch for a shared tunnel.")
        }
        var policy = liveTunnel.managedPolicy ?? ManagedTunnelPolicy()
        policy.killSwitchEnabled = enabled
        try await commandService.updateManagedTunnel(
            id: liveTunnel.id,
            name: liveTunnel.name,
            contents: nil,
            policy: policy,
            autoConnectRule: liveTunnel.autoConnectRule
        )
        await loadManagedTunnels()
        updateWarnings()
        log.info("Kill switch updated for shared tunnel \(liveTunnel.name): enabled=\(enabled)")
        if let refreshed = tunnels.first(where: { $0.id == liveTunnel.id }) {
            await applyKillSwitchToggle(for: refreshed, enabled: enabled)
        }
    }

    /// An administrator can switch a shared tunnel's kill switch on or off from another account while
    /// this one is connected: the policy reloads, but nothing armed or released the rules. Do it here,
    /// so the switch the app shows is the protection that is really loaded.
    private func reconcileManagedKillSwitch() async {
        guard !isShuttingDown else { return }
        let plan = ManagedKillSwitchPlan.actions(
            for: tunnels.map {
                ManagedKillSwitchPlan.Tunnel(id: $0.id, isManaged: $0.scope == .managed, isActive: $0.isActive,
                                             wantsKillSwitch: $0.isKillSwitchEnabled)
            },
            armed: killSwitchArmedTunnelIDs)
        guard !plan.isEmpty else { return }
        for id in plan.arm {
            if let tunnel = tunnels.first(where: { $0.id == id }) { await armKillSwitch(for: tunnel) }
        }
        for id in plan.disarm {
            if let tunnel = tunnels.first(where: { $0.id == id }) { await disarmKillSwitch(for: tunnel) }
        }
    }

    /// Applies an on/off toggle immediately rather than waiting for the next
    /// connect/disconnect: arms right away if the tunnel is already connected,
    /// disarms right away regardless of connection state (this is also how a
    /// tunnel stuck blocking after an unexpected drop gets released without
    /// requiring a reconnect).
    private func applyKillSwitchToggle(for tunnel: Tunnel, enabled: Bool) async {
        if enabled {
            if tunnel.isActive {
                await armKillSwitch(for: tunnel)
            }
        } else {
            await disarmKillSwitch(for: tunnel)
        }
    }

    private func armKillSwitch(for tunnel: Tunnel) async {
        guard !isShuttingDown else { return }
        guard let interfaceName = tunnel.interfaceName,
              let endpoint = tunnel.endpoint,
              let parsed = Self.parseEndpoint(endpoint)
        else {
            log.warning("Kill switch could not determine tunnel endpoint for \(tunnel.name); leaving traffic unprotected")
            try? await notificationService.postError(
                tunnelName: tunnel.name,
                message: "Kill switch could not be enabled: tunnel endpoint is unknown"
            )
            return
        }
        killSwitchLastKnownEntry[tunnel.id] = KillSwitchEntry(
            interfaceName: interfaceName,
            endpointHost: parsed.host,
            endpointPort: parsed.port
        )
        killSwitchArmedTunnelIDs.insert(tunnel.id)
        await syncKillSwitchState()
        log.info("Kill switch armed for \(tunnel.name)")
    }

    private func disarmKillSwitch(for tunnel: Tunnel) async {
        guard killSwitchArmedTunnelIDs.remove(tunnel.id) != nil else { return }
        killSwitchLastKnownEntry.removeValue(forKey: tunnel.id)
        await syncKillSwitchState()
        log.info("Kill switch disarmed for \(tunnel.name)")
    }

    /// Rebuilds the full kill-switch ruleset from every currently-armed tunnel's
    /// last-known interface/endpoint and pushes it to the helper in one call.
    /// Safe to call after every relevant event — the helper replaces the whole
    /// anchor's contents each time, so this is idempotent.
    private func syncKillSwitchState() async {
        guard !isShuttingDown else { return }
        networkSettingsOperations += 1
        defer { networkSettingsOperations -= 1 }
        let entries = killSwitchArmedTunnelIDs.compactMap { killSwitchLastKnownEntry[$0] }
        do {
            try await commandService.syncKillSwitch(entries: entries)
        } catch {
            log.error("Failed to sync kill switch rules: \(error.localizedDescription)")
            errorMessage = "Kill switch could not be updated: \(error.localizedDescription)"
        }
        updateWarnings()
    }

    // MARK: - Split DNS

    /// Lowercases and strips wildcard/leading-dot decoration; nil when not a valid domain.
    nonisolated static func normalizedSplitDNSDomain(_ raw: String) -> String? {
        WireGuardDNS.normalizedDomain(raw)
    }

    private static func normalizedUniqueDomains(_ domains: [String]) -> [String] {
        var seen = Set<String>()
        return domains.compactMap(normalizedSplitDNSDomain).filter { seen.insert($0).inserted }
    }

    /// True when changing to `domains` flips split DNS on or off for a connected
    /// tunnel — wg-quick applied (or skipped) the system-wide DNS at connect time, so
    /// only a reconnect makes that part take effect.
    func splitDNSChangeNeedsReconnect(for tunnel: Tunnel, newDomains: [String]) -> Bool {
        guard let live = tunnels.first(where: { $0.id == tunnel.id }), live.isActive else { return false }
        return live.effectiveSplitDNSDomains.isEmpty != Self.normalizedUniqueDomains(newDomains).isEmpty
    }

    /// Sets the domains this personal tunnel's DNS servers answer for, re-syncing the
    /// resolvers immediately and reconnecting when `reconnect` is set.
    func updateSplitDNSDomains(for tunnel: Tunnel, domains: [String], reconnect: Bool = false) {
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }),
              tunnels[index].scope == .personal else { return }
        tunnels[index].splitDNSDomains = Self.normalizedUniqueDomains(domains)
        tunnels[index].updatedAt = Date()
        savePersonalTunnelsOnly()
        let updated = tunnels[index]
        Task {
            if reconnect && updated.isActive {
                await disconnectTunnel(updated)
                await connectTunnel(updated)
            } else {
                await syncSplitDNSState()
            }
        }
    }

    /// Admin-only: sets the split DNS domains of a shared tunnel (stored in its policy).
    func updateManagedSplitDNSDomains(for tunnel: Tunnel, domains: [String], reconnect: Bool = false) async throws {
        guard let liveTunnel = tunnels.first(where: { $0.id == tunnel.id }), liveTunnel.scope == .managed else { return }
        guard currentUserIsAdministrator else {
            throw CommandError.managedTunnelFailed("Only an administrator can change split DNS for a shared tunnel.")
        }
        var policy = liveTunnel.managedPolicy ?? ManagedTunnelPolicy()
        policy.splitDNSDomains = Self.normalizedUniqueDomains(domains)
        try await commandService.updateManagedTunnel(
            id: liveTunnel.id,
            name: liveTunnel.name,
            contents: nil,
            policy: policy,
            autoConnectRule: liveTunnel.autoConnectRule
        )
        await loadManagedTunnels()
        updateWarnings()
        log.info("Split DNS updated for shared tunnel \(liveTunnel.name)")
        if reconnect, let refreshed = tunnels.first(where: { $0.id == liveTunnel.id }), refreshed.isActive {
            await disconnectTunnel(refreshed)
            await connectTunnel(refreshed)
        } else {
            await syncSplitDNSState()
        }
    }

    /// Pushes the full desired resolver set — every active personal tunnel with split
    /// DNS domains and at least one DNS server — to the helper. Idempotent, and the
    /// helper removes any resolver it owns that is no longer listed.
    private func syncSplitDNSState(force: Bool = false) async {
        guard !isShuttingDown else { return }
        networkSettingsOperations += 1
        defer { networkSettingsOperations -= 1 }
        let entries = tunnels.compactMap { tunnel -> SplitDNSEntry? in
            guard tunnel.isActive, !tunnel.effectiveSplitDNSDomains.isEmpty else { return nil }
            let servers = WireGuardDNS.servers(tunnel.dns).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            guard !servers.isEmpty else { return nil }
            return SplitDNSEntry(ownerId: tunnel.id.uuidString, domains: tunnel.effectiveSplitDNSDomains, servers: servers)
        }
        guard force || entries != lastSyncedSplitDNS else { return }
        lastSyncedSplitDNS = entries  // also on failure: retry on the next state change, not every poll
        do {
            try await commandService.syncSplitDNS(entries: entries)
        } catch {
            log.error("Failed to sync split DNS: \(error.localizedDescription)")
            if force || !entries.isEmpty { errorMessage = "Split DNS could not be applied: \(error.localizedDescription)" }
        }
    }

    // MARK: - Split tunnel exclusions

    /// Sets the tunnel's excluded-CIDR list and, if it's currently connected,
    /// immediately re-syncs the privileged routes to match.
    func updateExcludedRoutes(for tunnel: Tunnel, routes: [String]) {
        guard !isTunnelBusy(tunnel.id) else {
            errorMessage = "Wait for the tunnel operation to finish before changing bypass routes."
            return
        }
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return }
        guard tunnels[index].scope == .personal else { return }
        guard routes.isEmpty || tunnels[index].splitApps.isEmpty else {
            errorMessage = "Bypass routes cannot be used while this tunnel is limited to chosen apps."
            return
        }
        guard tunnels[index].inventoryCommand == nil || routes.isEmpty else {
            errorMessage = "Inventory-protected tunnels cannot use bypass routes."
            return
        }
        tunnels[index].excludedRoutes = routes
        tunnels[index].updatedAt = Date()
        savePersonalTunnelsOnly()
        guard tunnels[index].isActive else { return }
        let liveTunnel = tunnels[index]
        Task { await syncExcludedRoutes(for: liveTunnel) }
    }

    /// Installs/updates `tunnel`'s split-tunnel exclusion routes against the
    /// current default gateway, or flushes them if `excludedRoutes` is empty.
    /// A CIDR that isn't actually more specific than anything the tunnel already
    /// routes silently does nothing — there's no real CIDR-overlap check here for
    /// v1, matching `updateWarnings()`'s existing exact-string AllowedIPs comparison.
    private func syncExcludedRoutes(for tunnel: Tunnel) async {
        guard !isShuttingDown else { return }
        networkSettingsOperations += 1
        defer { networkSettingsOperations -= 1 }
        guard !tunnel.excludedRoutes.isEmpty else {
            try? await commandService.syncRoutes(ownerId: tunnel.id, entries: [])
            return
        }
        let discoveredRoute = await Task.detached {
            DefaultRouteService.currentDefaultRoute()
        }.value
        guard !isShuttingDown,
              let current = tunnels.first(where: { $0.id == tunnel.id }), current.isActive,
              current.excludedRoutes == tunnel.excludedRoutes else { return }
        guard let defaultRoute = discoveredRoute else {
            log.warning("Unable to determine default gateway; skipping route exclusions for \(tunnel.name)")
            return
        }
        let entries = tunnel.excludedRoutes.map { cidr in
            RouteEntry(
                cidr: cidr,
                gateway: defaultRoute.gateway,
                interfaceName: defaultRoute.gateway == nil ? defaultRoute.interfaceName : nil
            )
        }
        do {
            try await commandService.syncRoutes(ownerId: tunnel.id, entries: entries)
        } catch {
            log.warning("Failed to sync route exclusions for \(tunnel.name): \(error.localizedDescription)")
        }
    }

    func updateSplitApps(for tunnel: Tunnel, apps: [String]) {
        guard !isTunnelBusy(tunnel.id) else {
            errorMessage = "Wait for the tunnel operation to finish before changing the apps."
            return
        }
        guard let index = tunnels.firstIndex(where: { $0.id == tunnel.id }) else { return }
        guard tunnels[index].scope == .personal else { return }
        guard !tunnels[index].isActive else {
            errorMessage = "Disconnect the tunnel before changing the apps: its routes are set when it connects."
            return
        }
        guard apps.isEmpty || (tunnels[index].inventoryCommand == nil && !tunnels[index].isKillSwitchEnabled
                               && tunnels[index].excludedRoutes.isEmpty && chain(containing: tunnel.id) == nil) else {
            errorMessage = "App-based split cannot be combined with the kill switch, inventory protection, bypass routes or a multi-hop chain."
            return
        }
        tunnels[index].splitApps = apps.filter(AppSplit.isValidAppID)
        tunnels[index].updatedAt = Date()
        savePersonalTunnelsOnly()
        Task { await refreshAppSplitProxy() }
    }

    /// Tells the proxy extension which apps use which tunnel. A chosen app whose tunnel is
    /// down is blocked, not let out of the normal network.
    func refreshAppSplitProxy() async {
        let rules = AppSplit.proxyRules(tunnels.filter { $0.scope == .personal }.map {
            ($0.splitApps, $0.isActive ? $0.interfaceName : nil, $0.allowedIPs)
        })
        await appSplit.apply(rules: rules)
    }

    /// Gives the tunnel's interface the scoped default routes that only the chosen apps' sockets
    /// use. The system extension binds those sockets to the interface; nothing else follows them.
    private func syncAppSplitRoutes(for tunnel: Tunnel) async {
        guard let interface = tunnel.interfaceName else {
            log.warning("App-split routes for \(tunnel.name): no interface name yet")
            return
        }
        log.info("App-split routes for \(tunnel.name) on \(interface)")
        var entries = AppSplit.defaultDestinations.map {
            RouteEntry(cidr: $0, gateway: nil, interfaceName: interface, scoped: true)
        }
        if !tunnel.effectiveSplitDNSDomains.isEmpty {
            let servers = WireGuardDNS.servers(tunnel.dns).map { $0.trimmingCharacters(in: .whitespaces) }
            entries += AppSplit.dnsRouteCIDRs(servers: servers, allowedIPs: tunnel.allowedIPs).map {
                RouteEntry(cidr: $0, gateway: nil, interfaceName: interface)
            }
        }
        do {
            try await commandService.syncRoutes(ownerId: tunnel.appSplitRouteOwner, entries: entries)
        } catch {
            log.warning("Failed to install app-split routes for \(tunnel.name): \(error.localizedDescription)")
            await reportDrop(tunnel, message: "Connected, but the chosen apps cannot use this tunnel: \(error.localizedDescription)")
        }
    }

    // MARK: - Multi-hop chains

    /// The enabled chain `tunnelID` belongs to, as hop or exit, if any — regardless
    /// of whether the chain is currently connected. Used to route on-demand
    /// evaluation (`handleNetworkChange`) and chain-pairing exclusivity
    /// (`addHopChain`) through the chain, not the individual tunnel.
    private func chain(containing tunnelID: UUID) -> HopChain? {
        hopChains.first { $0.isEnabled && ($0.hopTunnelID == tunnelID || $0.exitTunnelID == tunnelID) }
    }

    /// The chain `tunnelID` belongs to, but only if that chain is actually fully
    /// established (both legs connected, i.e. brought up as a unit by
    /// `connectHopChain`) or mid-operation — i.e. only when a manual individual
    /// connect/disconnect could actually conflict with it. A chain that exists but
    /// isn't fully up — whether fully disconnected or with only one leg connected
    /// individually, outside the chain flow — shouldn't block using its member
    /// tunnels individually; only `connectTunnel`/`disconnectTunnel` use this.
    ///
    /// This must key off "both legs active", not "either leg active": with the
    /// latter, connecting one member individually (allowed, since the chain wasn't
    /// active yet) would immediately make every future individual disconnect of
    /// that same tunnel look like it conflicts with the chain, trapping the user —
    /// connect would work but disconnect never would, short of finding the chain's
    /// own disconnect control.
    private func activeOrBusyChain(containing tunnelID: UUID) -> HopChain? {
        guard let candidate = chain(containing: tunnelID) else { return nil }
        if connectingChains.contains(candidate.id) { return candidate }
        let hopActive = tunnels.first(where: { $0.id == candidate.hopTunnelID })?.isActive ?? false
        let exitActive = tunnels.first(where: { $0.id == candidate.exitTunnelID })?.isActive ?? false
        return (hopActive && exitActive) ? candidate : nil
    }

    /// Copies `configPath` to a throwaway temp file with any `[Interface] DNS = ...`
    /// line removed, and returns the temp file's URL. Used to stage a hop chain's hop
    /// leg without letting wg-quick touch system DNS for it — see `connectTunnel`'s
    /// `suppressSystemDNS` parameter for why.
    /// The staged config of an app-split tunnel: no routes and no DNS, see `AppSplit.rewrite`.
    private static func writeAppSplitConfig(from configPath: String) throws -> URL {
        let original = try String(contentsOfFile: configPath, encoding: .utf8)
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(UUID().uuidString).conf")
        try AppSplit.rewrite(original).write(to: tempURL, atomically: true, encoding: .utf8)
        return tempURL
    }

    private static func writeConfigWithoutDNS(from configPath: String) throws -> URL {
        let original = try String(contentsOfFile: configPath, encoding: .utf8)
        var inInterfaceSection = false
        let filteredLines = original.components(separatedBy: .newlines).filter { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") {
                inInterfaceSection = trimmed.caseInsensitiveCompare("[Interface]") == .orderedSame
                return true
            }
            guard inInterfaceSection else { return true }
            let key = trimmed.split(separator: "=", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            return key.caseInsensitiveCompare("DNS") != .orderedSame
        }
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(UUID().uuidString).conf")
        try filteredLines.joined(separator: "\n").write(to: tempURL, atomically: true, encoding: .utf8)
        return tempURL
    }

    func addHopChain(hopTunnelID: UUID, exitTunnelID: UUID) {
        guard !isTunnelBusy(hopTunnelID), !isTunnelBusy(exitTunnelID) else {
            errorMessage = "Wait for the tunnel operations to finish before adding a hop chain."
            return
        }
        guard hopTunnelID != exitTunnelID else { return }
        guard !tunnels.contains(where: { ($0.id == hopTunnelID || $0.id == exitTunnelID) && $0.inventoryCommand != nil }) else {
            errorMessage = "Inventory protection cannot be combined with hop chains."
            return
        }
        guard chain(containing: hopTunnelID) == nil, chain(containing: exitTunnelID) == nil else {
            errorMessage = "One of these tunnels is already part of another multi-hop chain."
            return
        }
        saveHopChains(hopChains + [HopChain(hopTunnelID: hopTunnelID, exitTunnelID: exitTunnelID)])
    }

    func removeHopChain(_ chain: HopChain) {
        saveHopChains(hopChains.filter { $0.id != chain.id })
    }

    /// Builds the host-route entry that steers `exitTunnel`'s own WireGuard traffic
    /// through `hopInterfaceName` instead of the physical interface, resolving a
    /// hostname endpoint to a literal IP first since `route(8)` needs one.
    private func exitRouteEntry(exitTunnel: Tunnel, hopInterfaceName: String) async -> RouteEntry? {
        guard let endpoint = exitTunnel.endpoint, let parsed = Self.parseEndpoint(endpoint) else { return nil }
        let resolved = await Task.detached {
            Self.resolveIPLiteral(parsed.host)
        }.value
        guard let exitPeerIP = resolved else { return nil }
        return RouteEntry(cidr: HopChain.hostCIDR(exitPeerIP), gateway: nil, interfaceName: hopInterfaceName)
    }

    /// Every route a chain needs: the exit's server through the hop and, when the exit would
    /// otherwise swallow it, the hop's server through the physical network. Nil if either
    /// cannot be worked out: a chain without them leaks or loops.
    private func chainRoutes(hop: Tunnel, exit: Tunnel, hopInterfaceName: String) async -> [RouteEntry]? {
        guard let exitEntry = await exitRouteEntry(exitTunnel: exit, hopInterfaceName: hopInterfaceName) else { return nil }
        guard let endpoint = hop.endpoint, let parsed = Self.parseEndpoint(endpoint) else { return nil }
        guard let server = await Task.detached(operation: { Self.resolveIPLiteral(parsed.host) }).value else { return nil }
        guard HopChain.needsHopServerRoute(hopServer: server, hopAllowedIPs: hop.allowedIPs, exitAllowedIPs: exit.allowedIPs) else {
            return [exitEntry]
        }
        let ipv6 = server.contains(":")
        guard let route = await Task.detached(operation: { DefaultRouteService.currentDefaultRoute(ipv6: ipv6) }).value else { return nil }
        return [exitEntry, RouteEntry(cidr: HopChain.hostCIDR(server), gateway: route.gateway,
                                      interfaceName: route.gateway == nil ? route.interfaceName : nil)]
    }

    /// The chain `tunnelID` is a leg of, while that chain is up: it has to go down and come back
    /// as a whole.
    func runningChain(containing tunnelID: UUID) -> HopChain? {
        HopChain.running(hopChains, active: activeTunnelIDs).first { $0.hopTunnelID == tunnelID || $0.exitTunnelID == tunnelID }
    }

    /// Brings up a hop chain: connects the hop tunnel, routes the exit tunnel's own
    /// WireGuard traffic through the hop's interface via a host route, then connects
    /// the exit tunnel — so the exit server sees the hop's IP, not the real one.
    /// Rolls back everything it started on any failure.
    func connectHopChain(_ chain: HopChain) async {
        guard canConnectTunnels else {
            if !isShuttingDown { errorMessage = connectionUnavailableReason }
            return
        }
        guard !connectingChains.contains(chain.id) else { return }
        guard let hop = tunnels.first(where: { $0.id == chain.hopTunnelID }),
              let exit = tunnels.first(where: { $0.id == chain.exitTunnelID }) else {
            errorMessage = "This multi-hop chain refers to a tunnel that no longer exists."
            return
        }
        guard !hop.isActive, !exit.isActive else {
            errorMessage = "Disconnect \(hop.name) and \(exit.name) individually before connecting them as a chain."
            return
        }

        connectingChains.insert(chain.id)
        defer { connectingChains.remove(chain.id) }
        log.info("Connecting hop chain: \(hop.name) -> \(exit.name)")

        await connectTunnel(hop, suppressSystemDNS: true)
        guard let liveHop = tunnels.first(where: { $0.id == hop.id }),
              liveHop.isActive, let hopInterface = liveHop.interfaceName else {
            errorMessage = "Failed to connect hop tunnel \(hop.name); multi-hop chain aborted."
            return
        }

        if isShuttingDown {
            await disconnectTunnel(liveHop)
            return
        }
        guard let routes = await chainRoutes(hop: liveHop, exit: exit, hopInterfaceName: hopInterface) else {
            errorMessage = "Could not work out the routes from \(hop.name) to \(exit.name); multi-hop chain aborted."
            await disconnectTunnel(liveHop)
            return
        }

        do {
            try await installHopRoutes(chain, routes, keepingHopServer: false)
        } catch {
            errorMessage = "Failed to route \(exit.name) through \(hop.name): \(error.localizedDescription)"
            await disconnectTunnel(liveHop)
            return
        }

        await connectTunnel(exit)
        guard let liveExit = tunnels.first(where: { $0.id == exit.id }), liveExit.isActive else {
            errorMessage = "Failed to connect exit tunnel \(exit.name); rolling back multi-hop chain."
            try? await commandService.syncRoutes(ownerId: chain.id, entries: [])
            await disconnectTunnel(liveHop)
            return
        }
        // With all traffic routed to the exit, wg-quick has just pointed the exit's server at the
        // physical gateway, over the route above: remove it and add it again.
        do {
            try await installHopRoutes(chain, routes, keepingHopServer: true)
        } catch {
            errorMessage = "Failed to keep \(exit.name) routed through \(hop.name): \(error.localizedDescription)"
            await disconnectTunnel(liveExit)
            try? await commandService.syncRoutes(ownerId: chain.id, entries: [])
            await disconnectTunnel(liveHop)
            return
        }
        log.info("Hop chain connected: \(hop.name) -> \(exit.name)")
    }

    /// Tears down a hop chain in reverse order: exit tunnel down, host route
    /// flushed, then hop tunnel down — so the exit's traffic never has to fall back
    /// to a route that's already gone.
    @discardableResult
    func disconnectHopChain(_ chain: HopChain) async -> Bool {
        guard !connectingChains.contains(chain.id) else { return false }
        connectingChains.insert(chain.id)
        defer { connectingChains.remove(chain.id) }

        if let exit = tunnels.first(where: { $0.id == chain.exitTunnelID }), exit.isActive || reconnectingTunnels.contains(exit.id) {
            guard await disconnectTunnel(exit) else { return false }
        }
        do {
            try await commandService.syncRoutes(ownerId: chain.id, entries: [])
        } catch {
            errorMessage = "Unable to remove the multi-hop route: \(error.localizedDescription)"
            return false
        }
        if let hop = tunnels.first(where: { $0.id == chain.hopTunnelID }), hop.isActive || reconnectingTunnels.contains(hop.id) {
            guard await disconnectTunnel(hop) else { return false }
        }
        let name = { (id: UUID) in self.tunnels.first { $0.id == id }?.name ?? "?" }
        log.info("Hop chain disconnected: \(name(chain.hopTunnelID)) -> \(name(chain.exitTunnelID))")
        return true
    }

    /// Re-derives the chain's host route after a wake-triggered restart of both
    /// legs — `interfaceName` can change across that restart just like it can for
    /// a standalone tunnel, so the route installed before sleep may now be stale.
    ///
    /// Also handles a subtler case even when the interface *name* doesn't change:
    /// `reconnectAfterWake` tears down and recreates the hop's utun interface
    /// (same name, new kernel object), and the kernel silently drops any route
    /// bound to the old one. A plain re-sync would see the same `RouteEntry`
    /// already tracked by the helper and skip re-issuing `route add` — so this
    /// flushes first to force a genuine re-add regardless of what's tracked.
    private func reconnectHopChainAfterWake(_ chain: HopChain) async {
        guard let hop = tunnels.first(where: { $0.id == chain.hopTunnelID }), hop.isActive,
              let hopInterface = hop.interfaceName,
              let exit = tunnels.first(where: { $0.id == chain.exitTunnelID }), exit.isActive else {
            return
        }
        guard let routes = await chainRoutes(hop: hop, exit: exit, hopInterfaceName: hopInterface) else {
            log.warning("Hop chain wake resync: could not work out the routes from \(hop.name) to \(exit.name)")
            await stopChainExit(chain, because: "its routes could not be worked out")
            return
        }
        do {
            // The network may have changed: the system can have dropped either route.
            try await installHopRoutes(chain, routes, keepingHopServer: false)
        } catch {
            log.warning("Hop chain wake resync failed for \(hop.name) -> \(exit.name): \(error.localizedDescription)")
            await stopChainExit(chain, because: "the route through \(hop.name) could not be restored")
        }
    }

    /// Removes first, so a route is added again even if the helper already tracks it. With the exit
    /// up, `keepingHopServer` leaves the hop server's route (every entry after the first) in place:
    /// without it, even for a moment, a full-tunnel exit takes the hop's packets and the two loop.
    private func installHopRoutes(_ chain: HopChain, _ entries: [RouteEntry], keepingHopServer: Bool) async throws {
        try await commandService.syncRoutes(ownerId: chain.id, entries: keepingHopServer ? Array(entries.dropFirst()) : [])
        try await commandService.syncRoutes(ownerId: chain.id, entries: entries)
    }

    private var activeTunnelIDs: Set<UUID> { Set(tunnels.filter(\.isActive).map(\.id)) }

    private func stopOrphanedExits(_ wasRunning: [HopChain]) async {
        for chain in HopChain.orphaned(wasRunning, active: activeTunnelIDs) where !connectingChains.contains(chain.id) {
            await stopChainExit(chain, because: "its first hop is down")
        }
    }

    /// Takes a chain's exit down. A kill switch armed on it stays armed, as after any drop.
    private func stopChainExit(_ chain: HopChain, because reason: String) async {
        guard let exit = tunnels.first(where: { $0.id == chain.exitTunnelID }), exit.isActive else { return }
        let wasBusy = !connectingChains.insert(chain.id).inserted
        defer { if !wasBusy { connectingChains.remove(chain.id) } }
        log.warning("Stopping \(exit.name), the exit of a multi-hop chain: \(reason)")
        let blocking = killSwitchArmedTunnelIDs.contains(exit.id)
        if blocking {
            do {
                try await commandService.stopTunnel(configPath: exit.runtimeConfigPath ?? exit.configPath)
            } catch {
                errorMessage = "Could not stop \(exit.name): \(error.localizedDescription). Disconnect it: \(reason)"
                return
            }
            if let index = tunnels.firstIndex(where: { $0.id == exit.id }) {
                tunnels[index].isActive = false
                tunnels[index].connectedAt = nil
                tunnels[index].runtimeConfigPath = nil
                tunnels[index].interfaceName = nil
                savePersonalTunnelsOnly()
                updateWarnings()
            }
        } else if await !disconnectTunnel(exit) {
            errorMessage = "Could not stop \(exit.name). Disconnect it: \(reason)"
            return
        }
        try? await commandService.syncRoutes(ownerId: chain.id, entries: [])
        await reportDrop(exit, message: "Disconnected because \(reason): on its own it would show its server your own address."
            + (blocking ? " The kill switch is blocking traffic." : ""))
    }

    /// Splits a `wg show`-style endpoint string ("host:port" or "[host]:port" for IPv6) into its parts.
    private static func parseEndpoint(_ endpoint: String) -> (host: String, port: Int)? {
        InterfaceMatcher.parseEndpoint(endpoint)
    }

    /// Resolves `host` to a literal IP address — passes it through unchanged if it
    /// already is one. Used for multi-hop's host route, which needs a literal, not
    /// a hostname. Blocking (DNS lookup) — call from a background task.
    nonisolated private static func resolveIPLiteral(_ host: String) -> String? {
        var addr4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 { return host }
        var addr6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 { return host }

        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else { return nil }
        defer { freeaddrinfo(result) }

        var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(
            first.pointee.ai_addr, first.pointee.ai_addrlen,
            &buffer, socklen_t(buffer.count),
            nil, 0,
            NI_NUMERICHOST
        ) == 0 else {
            return nil
        }
        return String(cString: buffer)
    }

    // MARK: - Network doctor

    /// Scans routes, DNS and other VPN software for conflicts with the active tunnels.
    func scanNetwork() async {
        await networkDoctor.scan(tunnels: tunnels, killSwitchArmed: killSwitchArmedTunnelIDs)
    }

    // MARK: - Warnings

    private func updateWarnings() {
        var warnings: [TunnelWarning] = []
        let active = tunnels.filter(\.isActive)

        let fullTunnels = active.filter { $0.allowedIPs.contains("0.0.0.0/0") }
        if fullTunnels.count > 1 {
            warnings.append(.multipleFullTunnels(fullTunnels.map(\.name)))
        }

        for i in active.indices {
            for j in active.index(after: i)..<active.endIndex {
                let aIPs = Set(active[i].allowedIPs)
                let bIPs = Set(active[j].allowedIPs)
                if !aIPs.isEmpty, !aIPs.isDisjoint(with: bIPs) {
                    warnings.append(.overlappingAllowedIPs(active[i].name, active[j].name))
                }
            }
        }

        let activeWithDNS = active.filter { !WireGuardDNS.servers($0.dns).isEmpty }
        if activeWithDNS.count > 1 {
            let dnsSets = activeWithDNS.map { Set(WireGuardDNS.servers($0.dns)) }
            if !dnsSets.dropFirst().allSatisfy({ $0 == dnsSets[0] }) {
                warnings.append(.conflictingDNS(activeWithDNS.map(\.name)))
            }
        }

        for tunnel in tunnels where killSwitchArmedTunnelIDs.contains(tunnel.id) && !tunnel.isActive {
            warnings.append(.killSwitchBlocking(tunnel.name))
        }

        let (leaks, leakWarnings) = currentIPFamilyLeaks(active: active)
        if ipFamilyLeaks != leaks {
            ipFamilyLeaks = leaks
        }
        if ipFamilyLeakWarnings != leakWarnings {
            ipFamilyLeakWarnings = leakWarnings
        }
        for tunnel in active {
            for leak in leakWarnings[tunnel.id] ?? [] {
                warnings.append(.ipFamilyLeak(tunnel.name, leak))
            }
        }

        let now = Date()
        for tunnel in active where HandshakeHealth.isUnanswered(
            isActive: tunnel.isActive, connectedAt: tunnel.connectedAt, lastHandshake: tunnel.lastHandshake,
            rxBytes: tunnel.rxBytes, txBytes: tunnel.txBytes, now: now) {
            warnings.append(.noHandshake(tunnel.name, tunnel.engine))
        }

        if activeWarnings != warnings {
            activeWarnings = warnings
        }
    }

    private func currentIPFamilyLeaks(active: [Tunnel]) -> (leaks: [UUID: [IPFamilyLeak]], warnings: [UUID: [IPFamilyLeak]]) {
        let activeIDs = Set(active.map(\.id))
        runningRouting = runningRouting.filter { activeIDs.contains($0.key) }
        // A tunnel adopted at launch was started from its saved config.
        for tunnel in active where runningRouting[tunnel.id] == nil {
            runningRouting[tunnel.id] = TunnelRouting(tunnel)
        }
        let inputs = active.map { tunnel in
            IPFamilyLeakInput(id: tunnel.id, routing: runningRouting[tunnel.id] ?? TunnelRouting(tunnel),
                              acknowledged: tunnel.scope == .personal && tunnel.ipFamilyLeakWarningAcknowledged)
        }
        let leaks = IPFamilyLeakDetector.leaks(
            connected: inputs,
            physicalFamilies: IPFamilyRouting.internetFamilies(ofPhysicalAddresses: networkMonitor.physicalAddresses),
            routeBypassedFamilies: routeBypassedFamilies,
            killSwitchArmed: active.contains { killSwitchArmedTunnelIDs.contains($0.id) })
        return (leaks, IPFamilyLeakDetector.warnings(from: leaks, connected: inputs))
    }

    /// Asks the routing table where public traffic of each fully routed family goes, then refreshes warnings.
    func checkIPFamilyRoutes() async {
        let active = tunnels.filter(\.isActive)
        let families = Set(IPFamily.allCases.filter { family in
            active.contains { tunnel in
                let routing = runningRouting[tunnel.id] ?? TunnelRouting(tunnel)
                return IPFamilyRouting.routesAll(family, allowedIPs: routing.allowedIPs)
                    && IPFamilyRouting.hasAddress(family, in: routing.address)
            }
        })
        let interfaces = active.compactMap(\.interfaceName)
        // interfaceName holds the config name until a status refresh maps it to its utun.
        if families.isEmpty || interfaces.count < active.count || !interfaces.allSatisfy({ $0.hasPrefix("utun") }) {
            routeBypassedFamilies = []
        } else {
            let tunnelInterfaces = Set(interfaces)
            routeBypassedFamilies = await Task.detached {
                RouteLookupService.bypassedFamilies(families, tunnelInterfaces: tunnelInterfaces,
                                                    lookup: RouteLookupService.interface(for:family:))
            }.value
        }
        updateWarnings()
    }

    // MARK: - Helpers

    private func helperNeedsReplacement(version: String) async -> Bool {
        guard version == WireGuardCommandService.expectedHelperVersion else { return true }
        do {
            let revision = try await commandService.helperProtocolRevision()
            if revision != WireGuardCommandService.expectedHelperProtocolRevision {
                log.warning(
                    "Privileged helper protocol revision \(revision) is stale; expected \(WireGuardCommandService.expectedHelperProtocolRevision)"
                )
                return true
            }
            return false
        } catch {
            log.warning("Privileged helper protocol check failed: \(error.localizedDescription)")
            return true
        }
    }

    private func effectiveHelperStatus() async -> (installed: Bool, requiresApproval: Bool, version: String?) {
        var installed = commandService.isHelperInstalled()
        var requiresApproval = commandService.helperRequiresApproval()
        var version: String?
        if requiresApproval || !installed {
            version = try? await commandService.helperVersion()
            if version != nil {
                // ponytail: SMAppService can lag behind launchd; a working XPC ping wins.
                installed = true
                requiresApproval = false
            }
        }
        return (installed, requiresApproval, version)
    }

    private func reportStorageIssue(_ message: String) {
        errorMessage = message
        log.error(message)
    }

    private func persistPersonalTunnels(_ updated: [Tunnel]) throws {
        try repository.save(updated.filter { $0.scope == .personal })
        if let warning = repository.recoveryWarning { reportStorageIssue(warning) }
    }

    private func appendPersonalTunnel(_ tunnel: Tunnel) throws {
        do {
            try persistPersonalTunnels(tunnels + [tunnel])
        } catch {
            try? configStorage.deleteConfig(at: URL(fileURLWithPath: tunnel.configPath))
            throw error
        }
        tunnels.append(tunnel)
    }

    private func savePersonalTunnelsOnly() {
        do { try persistPersonalTunnels(tunnels) }
        catch { reportStorageIssue("Unable to save tunnel metadata: \(error.localizedDescription)") }
    }

    /// Like `savePersonalTunnelsOnly`, but reports failure so inventory changes can roll back.
    func saveInventoryTunnels() throws {
        try persistPersonalTunnels(tunnels)
    }

    private func saveHopChains(_ updated: [HopChain]) {
        do {
            try hopChainRepository.save(updated)
            hopChains = updated
            if let warning = hopChainRepository.recoveryWarning { reportStorageIssue(warning) }
        } catch {
            reportStorageIssue("Unable to save multi-hop chains: \(error.localizedDescription)")
        }
    }

    @discardableResult
    private func loadManagedTunnels() async -> Bool {
        do {
            let managed = try await commandService.listManagedTunnels()
            let changed = managed != lastLoadedManagedTunnels
            lastLoadedManagedTunnels = managed

            var merged = managed
            let existingByID = Dictionary(uniqueKeysWithValues: tunnels.map { ($0.id, $0) })
            for index in merged.indices {
                merged[index].scope = .managed
                if let existing = existingByID[merged[index].id] {
                    merged[index].isActive = existing.isActive
                    merged[index].runtimeConfigPath = existing.runtimeConfigPath
                    merged[index].interfaceName = existing.interfaceName
                    merged[index].lastHandshake = existing.lastHandshake
                    merged[index].rxBytes = existing.rxBytes
                    merged[index].txBytes = existing.txBytes
                    merged[index].connectedAt = existing.connectedAt
                }
            }
            let updatedTunnels = tunnels.filter { $0.scope == .personal } + merged
            if updatedTunnels != tunnels {
                tunnels = updatedTunnels
            }
            if changed {
                log.info("Loaded \(merged.count) managed tunnels")
            }
            return true
        } catch {
            log.warning("Unable to load managed tunnels: \(error.localizedDescription)")
            return false
        }
    }

    var needsSetup: Bool {
        helperRequiresApproval || !environment.helperInstalled || !environment.binariesInstalled
    }

    private var connectionReadiness: TunnelConnectionReadiness {
        TunnelConnectionReadiness(environment: environment, isInitialized: isInitialized,
                                  isLoading: isLoading, needsSetup: needsSetup, isShuttingDown: isShuttingDown)
    }
    var canConnectTunnels: Bool { connectionReadiness.canConnect }
    var connectionUnavailableReason: String? { connectionReadiness.unavailableReason }

    var quitFailureReason: String? { shutdownCoordinator.failureReason }

    func prepareForQuit() async -> Bool {
        let ready = await shutdownCoordinator.prepare(using: self)
        if ready { await networkProfiles.releaseOnQuit() }
        return ready
    }

    func beginShutdown() {
        isShuttingDown = true
        stopPolling()
        networkChangeScheduler.cancel()
        devTools.stopAll()
        for tunnel in tunnels { networkMonitor.userDidDisconnect(tunnel.id) }
        log.info("Quit: waiting for pending operations before disconnecting tunnels")
    }

    func cancelQuit() async {
        await shutdownCoordinator.cancel(using: self)
    }

    func cancelShutdown() async {
        isShuttingDown = false
        // A partial shutdown may have stopped profiles while policy sync was suspended.
        // Reconcile their rules before resuming automation. Keep their manual suppression.
        if environment.helperInstalled {
            await syncKillSwitchState()
            await syncSplitDNSState(force: true)
        }
        startPolling()
    }

    func waitForPendingOperations() async -> Bool {
        let deadline = ProcessInfo.processInfo.systemUptime + 90
        while !isInitialized || isLoading || !connectingTunnels.isEmpty || !connectingChains.isEmpty
                || !disconnectingTunnels.isEmpty || isRestartingActiveTunnelInterfaces || pollingInProgress || networkSettingsOperations > 0 || networkChangeScheduler.isProcessing {
            guard ProcessInfo.processInfo.systemUptime < deadline else { return false }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        return true
    }

    func refreshForShutdown() async -> Bool {
        // The helper may have been removed while the app ran (e.g. by an uninstall).
        // Every request to it would fail, so judge by runtime evidence instead.
        if environment.helperInstalled, !WireGuardCommandService.launchdDiagnostics().registered {
            log.error("Quit: privileged helper is no longer registered with launchd")
            environment.helperInstalled = false
        }
        guard environment.helperInstalled else {
            let clean = !hasActiveTunnels && TunnelShutdownRuntimeProbe.hasNoRuntimeEvidence()
            if !clean { errorMessage = "Enable the privileged helper in Settings to confirm and stop existing tunnels before quitting." }
            return clean
        }
        // Setup may have returned before loading shared profiles. They still
        // need to be discovered and stopped when older tools are installed.
        guard await loadManagedTunnels(), await refreshStatus(reportError: false) else { return false }
        let knownPaths = Set(tunnels.compactMap(\.runtimeConfigPath))
        let unrecognized = statusMonitor.statusMap.values.contains { status in
            guard let path = status.runtimeConfigPath else { return false }
            return !knownPaths.contains(path)
        }
        if unrecognized {
            errorMessage = "A running WireTunnels configuration could not be matched to a saved tunnel. Restore its metadata before quitting."
        }
        return !unrecognized
    }

    func disconnectForShutdown() async -> Bool {
        await stopAllActive()
    }

    func restoreNetworkSettingsForShutdown() async -> Bool {
        guard environment.helperInstalled else { return !hasActiveTunnels }
        do {
            try await commandService.syncKillSwitch(entries: [])
            killSwitchArmedTunnelIDs.removeAll()
            killSwitchLastKnownEntry.removeAll()
            try await commandService.syncSplitDNS(entries: [])
            lastSyncedSplitDNS = []
            for ownerID in Set(tunnels.map(\.id) + hopChains.map(\.id)) {
                try await commandService.syncRoutes(ownerId: ownerID, entries: [])
            }
            try await commandService.recoverDNSState()
            log.info("Quit: all tunnels stopped and network settings restored")
            return true
        } catch {
            log.error("Quit cleanup failed: \(error.localizedDescription)")
            errorMessage = "Unable to finish quit cleanup: \(error.localizedDescription)"
            return false
        }
    }

    var hasActiveTunnels: Bool { tunnels.contains { $0.isActive } }
    var activeTunnelCount: Int { tunnels.filter { $0.isActive }.count }

    /// Total speed of the connected tunnels in Mbps, nil when none is connected. The exit leg of an
    /// active chain is left out: its traffic already travels inside the entry tunnel, so adding both
    /// would count it twice.
    var totalSpeedMbps: (down: Double, up: Double)? {
        let active = tunnels.filter(\.isActive)
        guard !active.isEmpty else { return nil }
        let exits = Set(hopChains.filter { chain in
            active.contains { $0.id == chain.hopTunnelID } && active.contains { $0.id == chain.exitTunnelID }
        }.map(\.exitTunnelID))
        var down = 0.0, up = 0.0
        for tunnel in active where !exits.contains(tunnel.id) {
            guard let last = trafficHistory[tunnel.id]?.last else { continue }
            down += last.rxRate * 8 / 1_000_000
            up += last.txRate * 8 / 1_000_000
        }
        return (down, up)
    }

    /// Warnings worth a different colour. A note (severity info, e.g. different DNS servers) is not one.
    var hasAttentionWarnings: Bool { activeWarnings.contains { $0.severity != .info } }
    var sharedTunnels: [Tunnel] { tunnels.filter { $0.scope == .managed } }
    var favoriteTunnels: [Tunnel] { tunnels.filter { $0.isFavorite && $0.scope == .personal } }

    private nonisolated static func currentUserIsAdministrator() -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/id")
        process.arguments = ["-Gn"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return false
        }
        guard process.terminationStatus == 0,
              let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) else {
            return false
        }
        return output.split(whereSeparator: \.isWhitespace).contains("admin")
    }

    func openHelperApprovalSettings() {
        commandService.openHelperApprovalSettings()
    }

    @discardableResult
    func stopAllActive() async -> Bool {
        // Stop exits before their hops and preserve a hop if its exit cannot stop.
        var failedMembers = Set<UUID>()
        var succeeded = true
        for chain in hopChains where chain.isEnabled {
            let hopActive = tunnels.first(where: { $0.id == chain.hopTunnelID })?.isActive ?? false
            let exitActive = tunnels.first(where: { $0.id == chain.exitTunnelID })?.isActive ?? false
            if (hopActive || exitActive), await !disconnectHopChain(chain) {
                succeeded = false
                failedMembers.formUnion([chain.hopTunnelID, chain.exitTunnelID])
            }
        }
        for tunnel in tunnels.filter({ $0.isActive && !failedMembers.contains($0.id) }) {
            if await !disconnectTunnel(tunnel) { succeeded = false }
        }
        return succeeded
    }

    func startAllFavorites() async {
        for tunnel in tunnels.filter({ $0.isFavorite && !$0.isActive }) {
            await connectTunnel(tunnel)
        }
    }

    func inspectConfig(at url: URL) throws -> ParsedConfig {
        try parser.parse(contentsOf: url)
    }

    func generateKeyPair() async throws -> (privateKey: String, publicKey: String) {
        guard environment.isReady else {
            errorMessage = ConfigManagementError.environmentNotReady.localizedDescription
            throw ConfigManagementError.environmentNotReady
        }
        do {
            return try await commandService.generateKeyPair()
        } catch {
            errorMessage = "Key generation failed: \(error.localizedDescription)"
            log.error(errorMessage ?? "Key generation failed")
            throw error
        }
    }

    @discardableResult
    func resetUserData() async -> Bool {
        var stopFailures: [String] = []
        for tunnel in tunnels.filter(\.isActive) {
            await disconnectTunnel(tunnel)
            if tunnels.first(where: { $0.id == tunnel.id })?.isActive == true {
                stopFailures.append(tunnel.name)
            }
        }

        do {
            let managed = tunnels.filter { $0.scope == .managed }
            if tunnels.contains(where: { $0.inventoryCommand != nil }) {
                guard stopFailures.isEmpty else { throw InventoryError.operation("Disconnect all inventory tunnels before resetting app data") }
                for tunnel in tunnels where tunnel.inventoryCommand != nil {
                    try await updateInventoryCommand(for: tunnel, command: nil)
                }
            }
            try resetService.reset()
            tunnels = managed
            activeWarnings = []
            ipFamilyLeaks = [:]
            ipFamilyLeakWarnings = [:]
            runningRouting = [:]
            routeBypassedFamilies = []
            trafficHistory = [:]
            trafficSnapshots = [:]
            log.clearLog()
            if !stopFailures.isEmpty {
                errorMessage = "App data was reset, but these tunnels could not be stopped: \(stopFailures.joined(separator: ", "))."
            } else {
                errorMessage = nil
            }
            return true
        } catch {
            errorMessage = "Reset app data failed: \(error.localizedDescription)"
            log.error(errorMessage ?? "Reset app data failed")
            return false
        }
    }

    // MARK: - Traffic History

    private func recordTrafficSample(tunnelId: UUID, rx: Int64, tx: Int64) {
        let now = Date()
        defer { trafficSnapshots[tunnelId] = (rx: rx, tx: tx, time: now) }

        guard let prev = trafficSnapshots[tunnelId] else {
            log.info("Traffic snapshot baseline set for \(tunnelId)")
            return
        }
        let dt = now.timeIntervalSince(prev.time)
        guard dt >= 0.5 else { return }

        let rxRate = max(0, Double(rx - prev.rx) / dt)
        let txRate = max(0, Double(tx - prev.tx) / dt)
        let sample = TrafficSample(timestamp: now, rxRate: rxRate, txRate: txRate)
        monitor.recordTraffic(tunnelID: tunnelId, rxBytesPerSecond: rxRate, txBytesPerSecond: txRate, at: now)

        var samples = trafficHistory[tunnelId, default: []]
        samples.append(sample)
        if samples.count > maxTrafficSamples {
            samples.removeFirst(samples.count - maxTrafficSamples)
        }
        trafficHistory[tunnelId] = samples
    }
}

enum ConnectionTestResult {
    case success(averageMs: Double, throughputMbps: Double?)
    case unreachable
    case unknownEndpoint
}

enum ConfigManagementError: LocalizedError {
    case invalidConfiguration([ConfigValidationError])
    case environmentNotReady

    var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let errors):
            return "Invalid WireGuard configuration: "
                + errors.map(\.message).joined(separator: "; ")
        case .environmentNotReady:
            return "Install and verify the bundled WireGuard tools before generating keys."
        }
    }
}

private extension TunnelRouting {
    init(_ tunnel: Tunnel) {
        self.init(address: tunnel.address ?? [], allowedIPs: tunnel.allowedIPs, dns: tunnel.dns)
    }
}
