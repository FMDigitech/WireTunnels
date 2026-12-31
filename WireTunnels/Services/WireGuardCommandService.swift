import Foundation
import Security
import ServiceManagement

/// DNS servers that should answer only for `domains` (macOS /etc/resolver split DNS),
/// owned by one tunnel. Shared with the helper's identically-shaped type.
struct SplitDNSEntry: Codable, Equatable {
    let ownerId: String
    let domains: [String]
    let servers: [String]
}

/// A privileged route to install/remove. `cidr` is the network or host (e.g.
/// "10.0.5.0/24" or "203.0.113.9/32") to steer; exactly one of `gateway`/
/// `interfaceName` must be set. Shared by split-tunnel exclusions (route to the
/// physical gateway) and multi-hop chaining (host route to a hop's utun interface).
struct RouteEntry: Codable, Equatable {
    let cidr: String
    let gateway: String?
    let interfaceName: String?
    /// A default route that only sockets bound to `interfaceName` use (app-based split tunnel).
    var scoped: Bool? = nil
}

@MainActor
final class WireGuardCommandService {
    nonisolated static let helperMachServiceName = "com.fmdigitech.WireTunnels.helper"
    nonisolated static let expectedHelperVersion = "1.2.3"
    nonisolated static let expectedHelperProtocolRevision = "ethernet-subnets-v1-helper-tools-profile-dns-awg-engine-marker-proxy-flush-listening-ports-profile-firewall-user-kill-switch-app-split-routes-6-inventory-block-option"
    private static let helperCheckTimeoutNanoseconds: UInt64 = 3_000_000_000
    private static let keyGenerationTimeoutNanoseconds: UInt64 = 10_000_000_000
    nonisolated private static let operationTimeoutNanoseconds: UInt64 = 30_000_000_000
    // Startup can need a separate DNS recovery attempt after a terminated
    // wg-quick command. Let those bounded helper operations finish first.
    nonisolated private static let tunnelOperationTimeoutNanoseconds: UInt64 = 75_000_000_000
    private static let toolStatusTimeoutNanoseconds: UInt64 = 60_000_000_000
    // Plist must be at Contents/Library/LaunchDaemons/ in the app bundle
    nonisolated static let helperPlistName = "com.fmdigitech.WireTunnels.helper.plist"

    private var connection: NSXPCConnection?
    private var seenCommandEvents: Set<UUID> = []
    private let injectedHelper: WireguardHelperProtocol?

    init(helper: WireguardHelperProtocol? = nil) { injectedHelper = helper }
    // Kept alive across calls so the admin credential it caches is reused instead
    // of re-prompting for a password on every shared-tunnel operation. macOS ties
    // that cache to the specific AuthorizationRef, not just the login session.
    private var authorizationRef: AuthorizationRef?
    // ponytail: fresh instance per access, not stored — SMAppService.status can
    // go stale on a long-lived instance (macOS keeps toggling Login Items live,
    // reused SMAppService objects don't always pick it up without a relaunch).
    private var daemonService: SMAppService {
        SMAppService.daemon(plistName: Self.helperPlistName)
    }

    func isHelperInstalled() -> Bool {
        daemonService.status == .enabled
    }

    var helperStatusDescription: String {
        switch daemonService.status {
        case .enabled: return "enabled"
        case .requiresApproval: return "requiresApproval"
        case .notRegistered: return "notRegistered"
        case .notFound: return "notFound"
        @unknown default: return "unknown(\(daemonService.status.rawValue))"
        }
    }

    struct HelperLaunchdDiagnostics {
        let summary: String
        /// launchd holds a registration it refuses to spawn (EX_CONFIG / spawn
        /// scheduled). Happens when the app bundle is replaced after the daemon
        /// was registered: the mach endpoint stays alive so XPC connects, but
        /// every call times out because the helper process never starts.
        let staleRegistration: Bool
        /// launchd has a job for the helper. False once it was removed (e.g. by an
        /// uninstall) even though SMAppService may still report it enabled.
        var registered = true
    }

    nonisolated static let staleRegistrationRecoveryMessage = """
        The helper's launchd registration is stale (this happens after the app is updated or moved). \
        Quit WireTunnels, run in Terminal: sudo launchctl bootout system/\(helperMachServiceName) — \
        then reopen the app and use Re-detect. If it persists, toggle WireTunnels off and on in \
        System Settings > General > Login Items & Extensions, then restart the Mac.
        """

    /// Reads launchd's view of the helper daemon (works unprivileged).
    /// SMAppService.status only reflects the BTM disposition; this reveals
    /// whether launchd can actually spawn the helper.
    nonisolated static func launchdDiagnostics() -> HelperLaunchdDiagnostics {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["print", "system/\(helperMachServiceName)"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return HelperLaunchdDiagnostics(
                summary: "launchctl unavailable: \(error.localizedDescription)",
                staleRegistration: false
            )
        }
        let output = String(
            data: pipe.fileHandleForReading.readDataToEndOfFile(),
            encoding: .utf8
        ) ?? ""
        guard process.terminationStatus == 0 else {
            return HelperLaunchdDiagnostics(
                summary: "helper has no launchd registration (launchctl exit \(process.terminationStatus))",
                staleRegistration: false,
                registered: false
            )
        }
        let markers = ["state =", "last exit code", "runs =", "path =", "program identifier"]
        let summary = output.split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { line in markers.contains { line.contains($0) } }
            .joined(separator: "; ")
        let stale = output.contains("last exit code = 78")
            || output.contains("spawn scheduled")
        return HelperLaunchdDiagnostics(
            summary: summary.isEmpty ? "registered, no spawn detail available" : summary,
            staleRegistration: stale
        )
    }

    func helperRequiresApproval() -> Bool {
        daemonService.status == .requiresApproval
    }

    func openHelperApprovalSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    func installHelper(replacingExisting: Bool = false) async throws {
        do {
            guard isInstalledApplicationBundle else {
                throw CommandError.helperReplacementRequiresInstalledApp
            }
            if replacingExisting {
                // Stale BTM records can report any status — always attempt
                // unregister so register() creates a fresh record. Ignore
                // failures: a half-dead record often rejects unregister too.
                try? await unregisterHelper()
                invalidateConnection()
            }
            do {
                try daemonService.register()
            } catch {
                // register() right after unregister() reliably fails with
                // "Operation not permitted" — launchd needs a moment to drop
                // the old registration before it accepts a new one.
                guard replacingExisting else { throw error }
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                try daemonService.register()
            }
            if daemonService.status == .requiresApproval {
                throw CommandError.helperApprovalRequired
            }
        } catch CommandError.helperApprovalRequired {
            throw CommandError.helperApprovalRequired
        } catch {
            if daemonService.status == .requiresApproval {
                throw CommandError.helperApprovalRequired
            }
            throw CommandError.helperInstallFailed(error.localizedDescription)
        }
    }

    private var isInstalledApplicationBundle: Bool {
        Bundle.main.bundleURL.standardizedFileURL.path.hasPrefix("/Applications/")
    }

    private func unregisterHelper() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            daemonService.unregister { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    private func makeConnection() -> NSXPCConnection {
        let conn = NSXPCConnection(machServiceName: Self.helperMachServiceName, options: .privileged)
        conn.remoteObjectInterface = NSXPCInterface(with: WireguardHelperProtocol.self)
        conn.resume()
        return conn
    }

    private func getHelper() throws -> WireguardHelperProtocol {
        if let injectedHelper { return injectedHelper }
        if connection == nil { connection = makeConnection() }
        guard let helper = proxyWithErrorHandler({ [weak self] error in
            Task { @MainActor in
                self?.connection = nil
            }
        }) else {
            throw CommandError.connectionFailed
        }
        return helper
    }

    private func proxyWithErrorHandler(_ handler: @escaping (Error) -> Void) -> WireguardHelperProtocol? {
        if let injectedHelper { return injectedHelper }
        return connection?.remoteObjectProxyWithErrorHandler(handler) as? WireguardHelperProtocol
    }

    /// The helper serves one request at a time per connection, and a timeout closes it. With
    /// `ownConnection` a request neither waits behind a stuck status poll nor fails with it.
    private func performHelperOperation<T>(
        timeoutDescription: String,
        timeoutNanoseconds: UInt64 = operationTimeoutNanoseconds,
        invalidateOnTimeout: Bool = true,
        ownConnection: Bool = false,
        invoke: @escaping (
            WireguardHelperProtocol,
            @escaping (Result<T, Error>) -> Void
        ) -> Void
    ) async throws -> T {
        let own = ownConnection && injectedHelper == nil ? makeConnection() : nil
        if own == nil { _ = try getHelper() }
        let operationID = String(UUID().uuidString.prefix(8))
        let started = ProcessInfo.processInfo.systemUptime
        let quiet = timeoutDescription == "Refreshing tunnel status" || timeoutDescription == "Reading helper diagnostics"
        if !quiet { LogService.shared.info("Helper request \(operationID): \(timeoutDescription) started") }
        return try await withCheckedThrowingContinuation { continuation in
            var hasResumed = false
            var slowTask: Task<Void, Never>?
            let resume: (Result<T, Error>) -> Void = { result in
                guard !hasResumed else { return }
                hasResumed = true
                slowTask?.cancel()
                own?.invalidate()
                let elapsed = String(format: "%.3f", ProcessInfo.processInfo.systemUptime - started)
                switch result {
                case .success:
                    if !quiet || ProcessInfo.processInfo.systemUptime - started >= 1 {
                        LogService.shared.info("Helper request \(operationID): \(timeoutDescription) completed in \(elapsed)s")
                    }
                case .failure(let error):
                    LogService.shared.error("Helper request \(operationID): \(timeoutDescription) failed after \(elapsed)s: \(error.localizedDescription)")
                }
                continuation.resume(with: result)
            }
            slowTask = Task { @MainActor in
                while !Task.isCancelled {
                    try? await AwakeTimeout.wait(nanoseconds: 5_000_000_000)
                    guard !Task.isCancelled else { return }
                    LogService.shared.warning("Helper request \(operationID): \(timeoutDescription) still waiting after \(String(format: "%.1f", ProcessInfo.processInfo.systemUptime - started))s")
                }
            }

            let timeoutTask = Task { @MainActor [weak self] in
                try? await AwakeTimeout.wait(nanoseconds: timeoutNanoseconds)
                guard !Task.isCancelled else { return }
                if invalidateOnTimeout, own == nil { self?.invalidateConnection() }
                resume(.failure(CommandError.operationTimedOut(timeoutDescription)))
            }

            let onError: (Error) -> Void = { [weak self] error in
                Task { @MainActor in
                    timeoutTask.cancel()
                    if own == nil { self?.connection = nil }
                    resume(.failure(CommandError.connectionInterrupted(error.localizedDescription)))
                }
            }
            guard let proxy = own.map({ $0.remoteObjectProxyWithErrorHandler(onError) as? WireguardHelperProtocol })
                ?? proxyWithErrorHandler(onError) else {
                timeoutTask.cancel()
                resume(.failure(CommandError.connectionFailed))
                return
            }

            invoke(proxy) { result in
                Task { @MainActor in
                    timeoutTask.cancel()
                    resume(result)
                }
            }
        }
    }

    func helperVersion() async throws -> String {
        _ = try getHelper()
        return try await withCheckedThrowingContinuation { continuation in
            var hasResumed = false
            let resume: (Result<String, Error>) -> Void = { result in
                guard !hasResumed else { return }
                hasResumed = true
                continuation.resume(with: result)
            }

            let timeoutTask = Task { @MainActor [weak self] in
                try? await AwakeTimeout.wait(nanoseconds: Self.helperCheckTimeoutNanoseconds)
                guard !Task.isCancelled else { return }
                self?.invalidateConnection()
                resume(.failure(CommandError.helperCheckTimedOut))
            }

            guard let proxy = proxyWithErrorHandler({ [weak self] error in
                Task { @MainActor in
                    timeoutTask.cancel()
                    self?.connection = nil
                    resume(.failure(CommandError.connectionInterrupted(error.localizedDescription)))
                }
            }) else {
                timeoutTask.cancel()
                resume(.failure(CommandError.connectionFailed))
                return
            }

            proxy.helperVersion { version in
                Task { @MainActor in
                    timeoutTask.cancel()
                    resume(.success(version))
                }
            }
        }
    }

    func helperProtocolRevision() async throws -> String {
        _ = try getHelper()
        return try await withCheckedThrowingContinuation { continuation in
            var hasResumed = false
            let resume: (Result<String, Error>) -> Void = { result in
                guard !hasResumed else { return }
                hasResumed = true
                continuation.resume(with: result)
            }

            let timeoutTask = Task { @MainActor [weak self] in
                try? await AwakeTimeout.wait(nanoseconds: Self.helperCheckTimeoutNanoseconds)
                guard !Task.isCancelled else { return }
                self?.invalidateConnection()
                resume(.failure(CommandError.helperCheckTimedOut))
            }

            guard let proxy = proxyWithErrorHandler({ [weak self] error in
                Task { @MainActor in
                    timeoutTask.cancel()
                    self?.connection = nil
                    resume(.failure(CommandError.connectionInterrupted(error.localizedDescription)))
                }
            }) else {
                timeoutTask.cancel()
                resume(.failure(CommandError.connectionFailed))
                return
            }

            proxy.helperProtocolRevision { revision in
                Task { @MainActor in
                    timeoutTask.cancel()
                    resume(.success(revision))
                }
            }
        }
    }

    /// Asks the helper whether its WireGuard tools verify; nil when they do, otherwise why
    /// not. The helper first reinstalls them from its own bundle when they fail, so a call
    /// right after registering waits for that install.
    func toolStatus() async throws -> String? {
        let problem: String? = try await performHelperOperation(
            timeoutDescription: "Checking WireGuard tools",
            timeoutNanoseconds: Self.toolStatusTimeoutNanoseconds
        ) { helper, complete in
            helper.toolStatus { ready, errorMessage in
                complete(.success(ready ? nil : errorMessage ?? "WireGuard tools failed verification"))
            }
        }
        // Shows reinstalls and failed checks, including those from helper start and earlier runs.
        await logCommandDiagnostics()
        return problem
    }

    func startTunnel(configPath: String) async throws {
        let name = URL(fileURLWithPath: configPath).lastPathComponent
        do {
            try await performHelperOperation(timeoutDescription: "Starting tunnel \(name)", timeoutNanoseconds: Self.tunnelOperationTimeoutNanoseconds, ownConnection: true) { helper, complete in
                helper.startTunnel(named: name) { success, errorMessage in
                    complete(success
                        ? .success(())
                        : .failure(CommandError.tunnelStartFailed(errorMessage ?? "Unknown")))
                }
            }
            await logCommandDiagnostics()
        } catch {
            await logCommandDiagnostics()
            throw error
        }
    }

    func stopTunnel(configPath: String) async throws {
        let name = URL(fileURLWithPath: configPath).lastPathComponent
        do {
            try await performHelperOperation(timeoutDescription: "Stopping tunnel \(name)", timeoutNanoseconds: Self.tunnelOperationTimeoutNanoseconds, ownConnection: true) { helper, complete in
                helper.stopTunnel(named: name) { success, errorMessage in
                    complete(success
                        ? .success(())
                        : .failure(CommandError.tunnelStopFailed(errorMessage ?? "Unknown")))
                }
            }
            await logCommandDiagnostics()
        } catch {
            await logCommandDiagnostics()
            throw error
        }
    }

    private func logCommandDiagnostics() async {
        do {
            let data: Data = try await performHelperOperation(timeoutDescription: "Reading helper diagnostics", timeoutNanoseconds: 1_000_000_000, invalidateOnTimeout: false) { helper, complete in
                helper.commandDiagnostics { data, error in
                    if let data { complete(.success(data)) }
                    else { complete(.failure(CommandError.statusFailed(error ?? "Unable to read command diagnostics"))) }
                }
            }
            let events = try JSONDecoder().decode([HelperCommandEvent].self, from: data)
            for event in events where !seenCommandEvents.contains(event.id) {
                if let message = event.message {
                    if event.isError == true { LogService.shared.error("Helper: \(message)") }
                    else { LogService.shared.info("Helper: \(message)") }
                    continue
                }
                let status = event.exitCode.map { "; exit=\($0)" } ?? ""
                let line = "Helper command \(String(event.commandID.uuidString.prefix(8))) \(event.command): \(event.stage) at \(String(format: "%.3f", event.elapsed))s\(status)"
                if event.timedOut || event.exitCode.map({ $0 != 0 }) == true { LogService.shared.error(line) }
                else { LogService.shared.info(line) }
            }
            seenCommandEvents = Set(events.map(\.id))
        } catch {
            LogService.shared.warning("Helper command diagnostics unavailable: \(error.localizedDescription)")
        }
    }

    func recoverDNSState() async throws {
        try await performHelperOperation(timeoutDescription: "Restoring tunnel DNS", timeoutNanoseconds: 20_000_000_000) { helper, complete in
            helper.recoverDNSState { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.statusFailed(errorMessage ?? "DNS recovery failed")))
            }
        }
    }

    func syncKillSwitch(entries: [KillSwitchEntry]) async throws {
        let data = try JSONEncoder().encode(entries)
        return try await performHelperOperation(timeoutDescription: "Updating kill switch") { helper, complete in
            helper.syncKillSwitch(entries: data) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.killSwitchFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    /// Replaces the complete set of WireTunnels-managed split-DNS resolvers. Pass an
    /// empty array to remove them all.
    func syncSplitDNS(entries: [SplitDNSEntry]) async throws {
        let data = try JSONEncoder().encode(entries)
        return try await performHelperOperation(timeoutDescription: "Updating split DNS") { helper, complete in
            helper.syncSplitDNS(entries: data) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.splitDNSFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    /// Sets the system DNS servers for the active network profile; the helper restores the
    /// previous DNS on `releaseProfileDNS` and lets a connected tunnel's DNS win meanwhile.
    func applyProfileDNS(_ servers: [String]) async throws {
        let data = try JSONEncoder().encode(servers)
        return try await performHelperOperation(timeoutDescription: "Updating profile DNS") { helper, complete in
            helper.applyProfileDNS(servers: data) { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.profileDNSFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func releaseProfileDNS() async throws {
        return try await performHelperOperation(timeoutDescription: "Restoring profile DNS") { helper, complete in
            helper.releaseProfileDNS { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.profileDNSFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    /// Sets the proxy for the active network profile on the primary network service. The helper
    /// keeps what it replaced and puts it back on `releaseProfileProxy`.
    func applyProfileProxy(_ settings: ProxySettings) async throws {
        let data = try JSONEncoder().encode(settings)
        return try await performHelperOperation(timeoutDescription: "Updating profile proxy") { helper, complete in
            helper.applyProfileProxy(settings: data) { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.profileProxyFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func releaseProfileProxy() async throws {
        return try await performHelperOperation(timeoutDescription: "Restoring profile proxy") { helper, complete in
            helper.releaseProfileProxy { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.profileProxyFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func applyProfileFirewall() async throws {
        return try await performHelperOperation(timeoutDescription: "Turning the firewall on") { helper, complete in
            helper.applyProfileFirewall { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.profileFirewallFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func releaseProfileFirewall() async throws {
        return try await performHelperOperation(timeoutDescription: "Restoring the firewall") { helper, complete in
            helper.releaseProfileFirewall { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.profileFirewallFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func flushDNSCache() async throws {
        return try await performHelperOperation(timeoutDescription: "Flushing the DNS cache") { helper, complete in
            helper.flushDNSCache { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.flushDNSFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    /// `ownerId` identifies whose routes these are — a tunnel's own UUID for split-
    /// tunnel exclusions, or a `HopChain`'s UUID for the chain's host route. Pass an
    /// empty `entries` array to flush everything previously installed for that owner.
    func syncRoutes(ownerId: UUID, entries: [RouteEntry]) async throws {
        let data = try JSONEncoder().encode(entries)
        return try await performHelperOperation(timeoutDescription: "Updating routes") { helper, complete in
            helper.syncRoutes(ownerId: ownerId.uuidString, entries: data) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.routeSyncFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func getRuntimeStatusSnapshot() async throws -> WireGuardStatusSnapshot {
        let data: Data = try await performHelperOperation(timeoutDescription: "Refreshing tunnel status") { helper, complete in
            helper.runtimeStatusSnapshot { data, errorMessage in
                if let data {
                    complete(.success(data))
                } else {
                    complete(.failure(CommandError.statusFailed(errorMessage ?? "Unknown")))
                }
            }
        }
        return try JSONDecoder().decode(WireGuardStatusSnapshot.self, from: data)
    }


    func getWgShowOutput() async throws -> String {
        try await performHelperOperation(timeoutDescription: "Refreshing tunnel status") { helper, complete in
            helper.runWgShow { output, errorMessage in
                if let output = output {
                    complete(.success(output))
                } else {
                    complete(.failure(CommandError.statusFailed(errorMessage ?? "Unknown")))
                }
            }
        }
    }

    func updateInventoryRouting(_ request: InventoryRoutingRequest) async throws {
        let data = try JSONEncoder().encode(request)
        try await performHelperOperation(timeoutDescription: "Updating inventory AllowedIPs and routes") { helper, complete in
            helper.updateInventoryRouting(request: data) { success, message in
                complete(success ? .success(()) : .failure(InventoryError.operation(message ?? "Inventory routing failed")))
            }
        }
    }

    func generateKeyPair() async throws -> (privateKey: String, publicKey: String) {
        _ = try getHelper()
        return try await withCheckedThrowingContinuation { continuation in
            var hasResumed = false
            let resume: (Result<(privateKey: String, publicKey: String), Error>) -> Void = { result in
                guard !hasResumed else { return }
                hasResumed = true
                continuation.resume(with: result)
            }

            let timeoutTask = Task { @MainActor [weak self] in
                try? await AwakeTimeout.wait(nanoseconds: Self.keyGenerationTimeoutNanoseconds)
                guard !Task.isCancelled else { return }
                self?.invalidateConnection()
                resume(.failure(CommandError.keyGenerationFailed("Request timed out")))
            }

            guard let proxy = proxyWithErrorHandler({ [weak self] error in
                Task { @MainActor in
                    timeoutTask.cancel()
                    self?.connection = nil
                    resume(.failure(CommandError.connectionInterrupted(error.localizedDescription)))
                }
            }) else {
                timeoutTask.cancel()
                resume(.failure(CommandError.connectionFailed))
                return
            }

            proxy.generateKeyPair { privateKey, publicKey, errorMessage in
                Task { @MainActor in
                    timeoutTask.cancel()
                    if let privateKey, let publicKey {
                        resume(.success((privateKey, publicKey)))
                    } else {
                        resume(.failure(
                            CommandError.keyGenerationFailed(errorMessage ?? "Unknown")
                        ))
                    }
                }
            }
        }
    }

    func copyConfig(from sourcePath: String, to destPath: String, engine: TunnelEngine = .wireGuard) async throws {
        let name = URL(fileURLWithPath: destPath).lastPathComponent
        var contents: Data
        do {
            contents = try Data(contentsOf: URL(fileURLWithPath: sourcePath), options: .mappedIfSafe)
        } catch {
            throw CommandError.copyFailed(error.localizedDescription)
        }
        // The helper picks the engine from the staged text; the marker is how a chosen engine reaches it.
        if engine == .amneziaWG {
            guard let text = String(data: contents, encoding: .utf8) else {
                throw CommandError.copyFailed("The configuration is not valid UTF-8 text.")
            }
            contents = Data(EngineMarker.addingAmneziaWGMarker(to: text).utf8)
        }
        return try await performHelperOperation(timeoutDescription: "Staging tunnel configuration") { helper, complete in
            helper.stageConfig(named: name, contents: contents) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.copyFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func listManagedTunnels() async throws -> [Tunnel] {
        let data: Data = try await performHelperOperation(timeoutDescription: "Loading managed tunnels") { helper, complete in
            helper.listManagedTunnels { data, errorMessage in
                if let data {
                    complete(.success(data))
                } else {
                    complete(.failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
                }
            }
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode([Tunnel].self, from: data)
    }

    func readManagedConfig(id: UUID) async throws -> Data {
        let authorization = try adminAuthorizationToken()
        return try await performHelperOperation(timeoutDescription: "Reading managed tunnel configuration") { helper, complete in
            helper.readManagedConfig(id: id.uuidString, authorization: authorization) { data, errorMessage in
                if let data {
                    complete(.success(data))
                } else {
                    complete(.failure(CommandError.managedTunnelFailed(errorMessage ?? "Unable to read tunnel configuration")))
                }
            }
        }
    }

    func installManagedTunnel(name: String, contents: Data) async throws {
        let authorization = try adminAuthorizationToken()
        try await performHelperOperation(timeoutDescription: "Installing managed tunnel") { helper, complete in
            helper.installManagedTunnel(named: name, contents: contents, authorization: authorization) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func updateManagedTunnel(
        id: UUID,
        name: String,
        contents: Data?,
        policy: ManagedTunnelPolicy,
        autoConnectRule: AutoConnectRule
    ) async throws {
        let encoder = JSONEncoder()
        let policyData = try encoder.encode(policy)
        let ruleData = try encoder.encode(autoConnectRule)
        let authorization = try adminAuthorizationToken()
        try await performHelperOperation(timeoutDescription: "Updating managed tunnel") { helper, complete in
            helper.updateManagedTunnel(
                id: id.uuidString,
                name: name,
                contents: contents,
                policy: policyData,
                autoConnectRule: ruleData,
                authorization: authorization
            ) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func systemSettings() async throws -> SystemSettings {
        let data: Data = try await performHelperOperation(timeoutDescription: "Reading system settings") { helper, complete in
            helper.getSystemSettings { data, errorMessage in
                if let data {
                    complete(.success(data))
                } else {
                    complete(.failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
                }
            }
        }
        return try JSONDecoder().decode(SystemSettings.self, from: data)
    }

    func updateSystemSettings(_ settings: SystemSettings) async throws {
        let settingsData = try JSONEncoder().encode(settings)
        let authorization = try adminAuthorizationToken()
        try await performHelperOperation(timeoutDescription: "Updating system settings") { helper, complete in
            helper.setSystemSettings(settings: settingsData, authorization: authorization) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    /// Prompts for administrator credentials (a standard user can enter an admin's) without performing any privileged operation.
    func authorizeAdministrator() throws {
        _ = try adminAuthorizationToken()
    }

    func deleteManagedTunnel(id: UUID) async throws {
        let authorization = try adminAuthorizationToken()
        try await performHelperOperation(timeoutDescription: "Deleting managed tunnel") { helper, complete in
            helper.deleteManagedTunnel(id: id.uuidString, authorization: authorization) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func stageManagedConfig(id: UUID) async throws -> String {
        try await performHelperOperation(timeoutDescription: "Staging managed tunnel configuration") { helper, complete in
            helper.stageManagedConfig(id: id.uuidString) { path, errorMessage in
                if let path {
                    complete(.success(path))
                } else {
                    complete(.failure(CommandError.copyFailed(errorMessage ?? "Unknown")))
                }
            }
        }
    }

    func markManagedTunnelConnected(id: UUID) async throws {
        try await performHelperOperation(timeoutDescription: "Recording managed tunnel user") { helper, complete in
            helper.markManagedTunnelConnected(id: id.uuidString) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func markManagedTunnelDisconnected(id: UUID) async throws {
        try await performHelperOperation(timeoutDescription: "Clearing managed tunnel user") { helper, complete in
            helper.markManagedTunnelDisconnected(id: id.uuidString) { success, errorMessage in
                complete(success
                    ? .success(())
                    : .failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    /// Every process of the Mac that waits on a port; the helper answers administrators only.
    func listListeningSockets() async throws -> [ListeningSocket] {
        let data: Data = try await performHelperOperation(timeoutDescription: "Listing listening ports") { helper, complete in
            helper.listListeningSockets { data, errorMessage in
                if let data {
                    complete(.success(data))
                } else {
                    complete(.failure(CommandError.portsFailed(errorMessage ?? "Unknown")))
                }
            }
        }
        return try JSONDecoder().decode([ListeningSocket].self, from: data)
    }

    /// For processes of other users and of macOS: asks for an administrator password first.
    func terminateListeningProcess(_ request: TerminationRequest) async throws {
        let authorization = try adminAuthorizationToken()
        let data = try JSONEncoder().encode(request)
        try await performHelperOperation(timeoutDescription: "Ending a process") { helper, complete in
            helper.terminateListeningProcess(request: data, authorization: authorization) { success, errorMessage in
                complete(success ? .success(()) : .failure(CommandError.portsFailed(errorMessage ?? "Unknown")))
            }
        }
    }

    func listManagedTunnelUsers(id: UUID) async throws -> [ManagedTunnelUserSession] {
        let authorization = try adminAuthorizationToken()
        let data: Data = try await performHelperOperation(timeoutDescription: "Loading managed tunnel users") { helper, complete in
            helper.listManagedTunnelUsers(id: id.uuidString, authorization: authorization) { data, errorMessage in
                if let data {
                    complete(.success(data))
                } else {
                    complete(.failure(CommandError.managedTunnelFailed(errorMessage ?? "Unknown")))
                }
            }
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode([ManagedTunnelUserSession].self, from: data)
    }

    private func adminAuthorizationToken() throws -> Data {
        let authRef = try acquireAuthorizationRef()

        let flags: AuthorizationFlags = [.interactionAllowed, .extendRights, .preAuthorize]
        let copyStatus = "system.privilege.admin".withCString { rightName in
            var item = AuthorizationItem(
                name: rightName,
                valueLength: 0,
                value: nil,
                flags: 0
            )
            return withUnsafeMutablePointer(to: &item) { itemPointer in
                var rights = AuthorizationRights(count: 1, items: itemPointer)
                return AuthorizationCopyRights(authRef, &rights, nil, flags, nil)
            }
        }
        guard copyStatus == errAuthorizationSuccess else {
            throw CommandError.authorizationFailed(copyStatus)
        }

        var externalForm = AuthorizationExternalForm()
        let externalStatus = AuthorizationMakeExternalForm(authRef, &externalForm)
        guard externalStatus == errAuthorizationSuccess else {
            throw CommandError.authorizationFailed(externalStatus)
        }
        return withUnsafeBytes(of: &externalForm) { Data($0) }
    }

    private func acquireAuthorizationRef() throws -> AuthorizationRef {
        if let authorizationRef {
            return authorizationRef
        }
        var authRef: AuthorizationRef?
        let createStatus = AuthorizationCreate(nil, nil, AuthorizationFlags(), &authRef)
        guard createStatus == errAuthorizationSuccess, let authRef else {
            throw CommandError.authorizationFailed(createStatus)
        }
        authorizationRef = authRef
        return authRef
    }

    func invalidateConnection() {
        connection?.invalidate()
        connection = nil
    }

    deinit {
        if let authorizationRef {
            AuthorizationFree(authorizationRef, [])
        }
    }
}

enum CommandError: LocalizedError {
    case helperInstallFailed(String)
    case helperApprovalRequired
    case helperReplacementRequiresInstalledApp
    case connectionFailed
    case connectionInterrupted(String)
    case operationTimedOut(String)
    case helperCheckTimedOut
    case bundleNotFound
    case tunnelStartFailed(String)
    case tunnelStopFailed(String)
    case statusFailed(String)
    case keyGenerationFailed(String)
    case copyFailed(String)
    case authorizationFailed(OSStatus)
    case managedTunnelFailed(String)
    case killSwitchFailed(String)
    case routeSyncFailed(String)
    case splitDNSFailed(String)
    case profileDNSFailed(String)
    case profileProxyFailed(String)
    case profileFirewallFailed(String)
    case flushDNSFailed(String)
    case portsFailed(String)

    var errorDescription: String? {
        switch self {
        case .helperInstallFailed(let msg): return "Helper install failed: \(msg)"
        case .helperApprovalRequired:
            return "The privileged helper must be enabled in System Settings > General > Login Items & Extensions"
        case .helperReplacementRequiresInstalledApp:
            return "Move WireTunnels to /Applications and launch it from there before installing or updating the privileged helper."
        case .connectionFailed: return "Cannot connect to privileged helper"
        case .connectionInterrupted(let msg): return "Privileged helper connection failed: \(msg)"
        case .operationTimedOut(let operation):
            return "\(operation) timed out because the privileged helper did not respond."
        case .helperCheckTimedOut: return "Privileged helper did not respond within 3 seconds"
        case .bundleNotFound: return "App bundle path not found"
        case .tunnelStartFailed(let msg): return "Failed to start tunnel: \(msg)"
        case .tunnelStopFailed(let msg): return "Failed to stop tunnel: \(msg)"
        case .statusFailed(let msg): return "Failed to get status: \(msg)"
        case .keyGenerationFailed(let msg): return "Failed to generate WireGuard keys: \(msg)"
        case .copyFailed(let msg): return "Failed to copy config: \(msg)"
        case .authorizationFailed(let status): return "Administrator authorization failed (\(status))"
        case .managedTunnelFailed(let msg): return "Managed tunnel operation failed: \(msg)"
        case .killSwitchFailed(let msg): return "Kill switch update failed: \(msg)"
        case .routeSyncFailed(let msg): return "Route update failed: \(msg)"
        case .splitDNSFailed(let msg): return "Split DNS update failed: \(msg)"
        case .profileDNSFailed(let msg): return "Network profile DNS failed: \(msg)"
        case .profileProxyFailed(let msg): return "Network profile proxy failed: \(msg)"
        case .profileFirewallFailed(let msg): return "Network profile firewall failed: \(msg)"
        case .flushDNSFailed(let msg): return "Flushing the DNS cache failed: \(msg)"
        case .portsFailed(let msg): return msg
        }
    }
}
