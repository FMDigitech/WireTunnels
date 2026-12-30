import Combine
import Foundation
import NetworkExtension
import SystemExtensions
import os

/// Installs the WireTunnelsSplitProxy system extension and tells it which apps use which tunnel
/// (app-based split tunnel). The extension itself is in `WireTunnelsSplitProxy/`.
@MainActor
final class AppSplitProxyService: NSObject, ObservableObject {
    enum State: Equatable {
        case unknown
        /// macOS asked the user to allow the extension in System Settings.
        case needsApproval
        case ready
        case failed(String)
    }

    static let extensionID = "com.fmdigitech.WireTunnels.splitproxy"

    @Published private(set) var state: State = .unknown
    private let log = Logger(subsystem: "com.fmdigitech.WireTunnels", category: "app-split")
    private var pendingInstall: CheckedContinuation<Void, Error>?

    /// Asks macOS to install (or update) the extension. Returns when the user has allowed it.
    func installExtension() async {
        guard pendingInstall == nil else { return }
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                pendingInstall = continuation
                let request = OSSystemExtensionRequest.activationRequest(
                    forExtensionWithIdentifier: Self.extensionID, queue: .main)
                request.delegate = self
                OSSystemExtensionManager.shared.submitRequest(request)
            }
            state = .ready
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    private var queuedRules: [String: [AppSplit.Rule]]?
    private var applying: Task<Void, Never>?

    /// One change at a time, and only the latest rules: an earlier call may still be waiting for the
    /// user to allow the extension, and must not then put back rules for an old interface.
    func apply(rules: [String: [AppSplit.Rule]]) async {
        queuedRules = rules
        if applying == nil {
            applying = Task {
                while let next = queuedRules {
                    queuedRules = nil
                    await applyNow(rules: next)
                }
                applying = nil
            }
        }
        await applying?.value
    }

    /// Sets the apps the extension routes. An empty list stops the proxy and disables it, so
    /// it never keeps blocking apps nobody chose any more.
    private func applyNow(rules: [String: [AppSplit.Rule]]) async {
        do {
            let managers = try await NETransparentProxyManager.loadAllFromPreferences()
            guard !rules.isEmpty else {
                if let manager = managers.first, manager.isEnabled {
                    manager.isOnDemandEnabled = false
                    manager.connection.stopVPNTunnel()
                    manager.isEnabled = false
                    try await manager.saveToPreferences()
                }
                return
            }
            // Asks macOS to install the extension; it returns at once when it is already active.
            await installExtension()
            if case .failed = state { return }
            let manager = managers.first ?? NETransparentProxyManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.extensionID
            proto.serverAddress = "WireTunnels"
            proto.providerConfiguration = ["apps": rules.mapValues { $0.map(\.plist) }]
            manager.protocolConfiguration = proto
            manager.localizedDescription = "WireTunnels app split"
            manager.isEnabled = true
            // Starts the proxy at boot, so chosen apps are blocked until their tunnel is up.
            manager.onDemandRules = [NEOnDemandRuleConnect()]
            manager.isOnDemandEnabled = true
            try await manager.saveToPreferences()
            // A saved configuration must be loaded again before it can start, and a running
            // proxy only reads its configuration when it starts.
            try await manager.loadFromPreferences()
            if manager.connection.status != .disconnected && manager.connection.status != .invalid {
                manager.connection.stopVPNTunnel()
                await waitUntilStopped(manager)
            }
            try manager.connection.startVPNTunnel()
            state = .ready
        } catch {
            log.error("App split proxy: \(error.localizedDescription, privacy: .public)")
            state = .failed(error.localizedDescription)
        }
    }

    private func waitUntilStopped(_ manager: NETransparentProxyManager) async {
        // shortcut: polls for up to 5 s instead of observing NEVPNStatusDidChange; upgrade if restarts get slow.
        for _ in 0..<50 where manager.connection.status != .disconnected {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }
}

extension AppSplitProxyService: OSSystemExtensionRequestDelegate {
    nonisolated func request(_ request: OSSystemExtensionRequest,
                             actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in self.state = .needsApproval }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            self.pendingInstall?.resume()
            self.pendingInstall = nil
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in
            self.pendingInstall?.resume(throwing: error)
            self.pendingInstall = nil
        }
    }
}
