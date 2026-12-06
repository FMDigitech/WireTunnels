import Combine
import Foundation

// The Server card of one installed server (ROADMAP-PIATTAFORMA.md 1.3). Two channels, no agent:
// wtd's API through this Mac's tunnel (the owner token in the Keychain) for what the server
// knows, and SSH with the user's keys for the container: state, log, restart, update, uninstall.
// The sudo password, when the server needs one, stays in memory for this card only.

@MainActor
final class ServerCardModel: ObservableObject {
    enum Overview: Equatable {
        case loading
        /// The tunnel is off: nothing can be read through it.
        case tunnelOff
        /// The tunnel is on but wtd does not answer through it.
        case unreachable(String)
        case online(health: WTDStatus.Health, devices: [Device])
    }

    struct Device: Equatable, Identifiable {
        let peer: WTDStatus.Peer
        let stats: WTDStatus.Stats?
        var id: String { peer.id }
        var isThisMac: Bool
        var online: Bool { WTDStatus.isOnline(stats) }
    }

    @Published private(set) var record: ServerRecord
    @Published private(set) var overview: Overview = .loading
    @Published private(set) var container: ServerContainer?
    @Published private(set) var logs: [ServerLogLine] = []
    @Published private(set) var logsLoaded = false
    /// The action running now ("Restarting wtd"), nil when idle.
    @Published private(set) var activity: String?
    @Published var error: String?
    @Published var notice: String?
    /// The server asks for a sudo password: the card shows a field, the action waits for it.
    @Published private(set) var needsSudoPassword = false
    @Published var sudoPassword = ""

    private var sudo: SudoMode?
    /// The action that stopped to ask for the sudo password; it runs again once it is typed.
    private var pending: (() async -> Void)?
    private let onChange: (ServerRecord) -> Void
    private let onRemove: (ServerRecord) -> Void
    private let log = LogService.shared

    init(record: ServerRecord, onChange: @escaping (ServerRecord) -> Void, onRemove: @escaping (ServerRecord) -> Void) {
        self.record = record
        self.onChange = onChange
        self.onRemove = onRemove
    }

    private var runner: SSHRunner { SSHRunner(target: record.target) }

    /// A newer wtd found by the update check, or (before any check) the image this version of
    /// WireTunnels installs differs from the server's.
    var updateAvailable: Bool {
        if let updateStatus { return updateStatus.available && updateStatus.image != nil && !updateStatus.blocked }
        return ServerSetup.image != record.image
    }

    /// The image an update moves to: the one the check pinned, else the one this app installs.
    var updateTarget: String { updateStatus?.image ?? ServerSetup.image }

    // MARK: Through the tunnel

    func refresh(tunnelActive: Bool) async {
        guard tunnelActive else { overview = .tunnelOff; return }
        guard let token = ServerTokenStore.load(record.id) else {
            overview = .unreachable("This Mac's access token for the server is missing from the Keychain")
            return
        }
        do {
            let health = try await get("/v1/health", WTDStatus.Health.self, token: token)
            let peers = try await get("/v1/networks/\(record.networkID)/peers", WTDStatus.PeersBody.self, token: token).peers
            var devices: [Device] = []
            for peer in peers where peer.state != "revoked" {
                let stats = try? await get("/v1/peers/\(peer.id)/stats", WTDStatus.Stats.self, token: token)
                devices.append(Device(peer: peer, stats: stats, isThisMac: peer.id == record.peerID))
            }
            if record.setupIssue != nil && !record.tunnelName.isEmpty {
                // The server answers through this Mac's tunnel: the setup is complete after all.
                record.setupIssue = nil
                onChange(record)
            }
            if !record.isMember && activity == nil { await syncPlan(token: token) }
            overview = .online(health: health, devices: devices.sorted {
                ($0.online ? 0 : 1, $0.peer.name) < ($1.online ? 0 : 1, $1.peer.name)
            })
        } catch {
            overview = .unreachable(error.localizedDescription)
        }
    }

    /// Another administrator may have changed the network: show, and save, what wtd has now.
    private func syncPlan(token: String) async {
        guard let network = try? await get("/v1/networks/\(record.networkID)", WTDResponse.NetworkDetailBody.self, token: token).network else { return }
        let now = network.plan(deviceName: record.plan.deviceName)
        var plan = record.plan
        plan.networkName = now.networkName
        plan.subnet = now.subnet
        plan.listenPort = now.listenPort
        plan.endpointHost = now.endpointHost
        plan.dns = now.dns
        plan.access = now.access
        guard plan != record.plan else { return }
        record.plan = plan
        onChange(record)
    }

    private func get<T: Decodable>(_ path: String, _ type: T.Type, token: String) async throws -> T {
        guard let url = URL(string: "http://\(record.serverAddress):\(ServerSetup.apiPort)\(path)") else {
            throw ServerSetupError.invalid("Bad server address \(record.serverAddress)")
        }
        var request = URLRequest(url: url, timeoutInterval: 5)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        try await ServerTokenChannel.require(serverAddress: record.serverAddress, tunnelName: record.tunnelName)
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await ServerTokenChannel.session.data(for: request)
        } catch {
            throw ServerSetupError.invalid("wtd does not answer at \(record.serverAddress) through the tunnel")
        }
        if let http = response as? HTTPURLResponse, http.statusCode == 401 {
            throw ServerSetupError.invalid("The server refused this Mac's access token (expired or revoked)")
        }
        if let value = try? WTDStatus.decoder().decode(T.self, from: data) { return value }
        if let e = try? JSONDecoder().decode(WTDResponse.ErrorBody.self, from: data) { throw ServerSetupError.server(e.error) }
        throw ServerSetupError.server("Unexpected answer from wtd for \(path)")
    }

    // MARK: Over SSH

    func checkContainer() async {
        await act("Checking the container") {
            let out = try await self.root(ServerSetup.containerCommand, timeout: 60)
            self.container = ServerContainer.parse(out.stdout)
            if self.container == nil { self.notice = "There is no wtd container in \(ServerSetup.directory) on \(self.record.target.host)" }
        }
    }

    func loadLogs(lines: Int = 200) async {
        await act("Reading the log") {
            let out = try await self.root(ServerSetup.logsCommand(lines: lines), timeout: 60)
            self.logs = ServerLogLine.parse(out.stdout)
            self.logsLoaded = true
        }
    }

    func restart(tunnelActive: Bool) async {
        await act("Restarting wtd") {
            try await self.root(ServerSetup.restartCommand, timeout: 120)
            self.log.info("Restarted wtd on \(self.record.target.host)")
            self.notice = "wtd restarted"
            let out = try await self.root(ServerSetup.containerCommand, timeout: 60)
            self.container = ServerContainer.parse(out.stdout)
        }
        try? await Task.sleep(nanoseconds: 3_000_000_000)
        await refresh(tunnelActive: tunnelActive)
    }

    /// Moves the server to the image this version of WireTunnels installs, with wtd-update.sh:
    /// backup first, automatic rollback when the new image is not healthy.
    func update(tunnelActive: Bool) async {
        let image = updateTarget
        guard let command = ServerSetup.updateCommand(image: image) else { error = "The image \(image) is not valid"; return }
        await act("Updating wtd") {
            let out = try await self.root(command, timeout: 600, check: false)
            switch out.status {
            case 0:
                self.record.image = image
                self.onChange(self.record)
                self.notice = "wtd is now on \(image)"
                self.log.info("Updated wtd on \(self.record.target.host) to \(image)")
            case 2:
                self.error = "The new version did not start, so wtd went back to the previous one with its data. Nothing was lost"
            default:
                throw ServerSetupError.command("Update", ServerSetupModel.lastLines(out.stdout + "\n" + out.stderr))
            }
        }
        await refresh(tunnelActive: tunnelActive)
        await checkForUpdates()
    }

    /// Removes wtd from the server, then this Mac's tunnel, token and record.
    func uninstall(tunnels: TunnelManager) async {
        await act("Uninstalling") {
            for command in ServerSetup.removeCommands(plan: self.record.plan, firewall: self.record.firewallOpened) {
                try await self.root(command, timeout: 300)
            }
            self.log.info("Uninstalled wtd from \(self.record.target.host)")
            await self.forgetOnThisMac(tunnels: tunnels)
        }
    }

    /// Only this Mac's side, for a server that is already gone.
    func forgetOnThisMac(tunnels: TunnelManager) async {
        if let tunnel = tunnels.tunnels.first(where: { $0.name == record.tunnelName }) {
            // A leg of a running chain cannot be stopped alone: the chain goes down, and the hop
            // comes back if the server's tunnel was the exit. The other way round stays off: an
            // exit without its hop would go out from your own address.
            var hop: UUID?
            if let chain = tunnels.runningChain(containing: tunnel.id) {
                if await tunnels.disconnectHopChain(chain), chain.exitTunnelID == tunnel.id { hop = chain.hopTunnelID }
            } else if tunnel.isActive {
                _ = await tunnels.disconnectTunnel(tunnel)
            }
            if let live = tunnels.tunnels.first(where: { $0.id == tunnel.id }) { tunnels.deleteTunnel(live) }
            if let live = tunnels.tunnels.first(where: { $0.id == hop }) { await tunnels.connectTunnel(live) }
            // Without its record the tunnel could no longer be removed from here: keep both.
            guard !tunnels.tunnels.contains(where: { $0.id == tunnel.id }) else {
                error = "Could not remove the tunnel \(record.tunnelName): disconnect it, then try again."
                return
            }
        }
        ServerTokenStore.delete(record.id)
        log.info("Forgot the server \(record.target.host) on this Mac")
        onRemove(record)
    }

    func submitSudoPassword() async {
        guard !sudoPassword.isEmpty else { return }
        sudo = .password(sudoPassword)
        needsSudoPassword = false
        let action = pending
        pending = nil
        await action?()
    }

    func cancelSudoPassword() {
        pending = nil
        needsSudoPassword = false
        sudoPassword = ""
    }

    func forgetSudoPassword() {
        sudoPassword = ""
        if case .password = sudo { sudo = nil }
    }

    // MARK: Monitoring

    @Published private(set) var host: HostStats?
    @Published private(set) var containerStats: ContainerStats?
    @Published private(set) var monitorProblem: String?
    @Published private(set) var containerStatsNeedPassword = false

    /// The machine (no root, never asks for a password) and, when root needs no password, the
    /// container. Quiet: a failure shows in the monitor, not as an error banner.
    func refreshMonitor() async {
        guard record.hasSSH else { return }
        // This Mac has its own monitor in macOS: only the container is read.
        if record.isLocal {
            if let out = try? await runner.run(ServerSetup.containerStatsCommand, sudo: .root, timeout: 60), out.status == 0 {
                containerStats = ContainerStats.parse(out.stdout)
                monitorProblem = nil
            } else {
                monitorProblem = "wtd's container cannot be read. Is Docker Desktop running?"
            }
            return
        }
        if !publicAddressChecked { await findPublicAddress() }
        do {
            let out = try await runner.run(ServerSetup.hostStatsScript, timeout: 30)
            if out.status != 0, let problem = SSHRunner.connectionProblem(out.stderr) { throw problem }
            host = HostStats.parse(out.stdout)
            monitorProblem = host == nil ? "The server did not report its state" : nil
        } catch {
            monitorProblem = "Cannot read the server over SSH: \(error.localizedDescription)"
            return
        }
        if sudo == nil, let out = try? await runner.run(ServerSetup.sudoCheckScript, timeout: 30) {
            sudo = ServerSetup.sudoMode(fromCheck: out.stdout)
        }
        // nil: the server wants a sudo password the user has not typed in this card yet.
        guard let sudo else {
            containerStatsNeedPassword = true
            return
        }
        containerStatsNeedPassword = false
        if sudo == .helper,
           let out = try? await runner.run(ServerSetup.toolsVersionCommand, sudo: sudo, timeout: 30), out.status == 0,
           ServerSetup.toolsOutdated(out.stdout) {
            monitorProblem = ServerSetup.outdatedToolsMessage
        }
        if let out = try? await runner.run(ServerSetup.containerStatsCommand, sudo: sudo, timeout: 60) {
            if out.status == 0 {
                containerStats = ContainerStats.parse(out.stdout)
            } else if out.stderr.contains("unknown action") {
                monitorProblem = ServerSetup.outdatedToolsMessage
            }
        }
    }

    /// The container's use on request, asking for the sudo password if the server needs one.
    func loadContainerStats() async {
        await act("Reading the container's use") {
            let out = try await self.root(ServerSetup.containerStatsCommand, timeout: 60)
            self.containerStats = ContainerStats.parse(out.stdout)
            self.containerStatsNeedPassword = false
        }
    }

    // MARK: Public address

    /// The address the Internet sees the server with, asked from the server itself; nil until
    /// known or when the server has none (it is behind another network's NAT only).
    @Published private(set) var publicAddress: String?
    @Published private(set) var publicAddressChecked = false

    func findPublicAddress() async {
        guard record.hasSSH, !record.isLocal else { return }
        if let out = try? await runner.run(ServerSetup.publicAddressScript, timeout: 30) {
            publicAddress = ServerSetup.publicAddress(from: out.stdout)
        }
        publicAddressChecked = true
    }

    /// The address new devices get in their configuration (QR, file, answer code, and the
    /// devices people add themselves). This Mac's own tunnel keeps the address it uses.
    func setEndpoint(_ host: String) async {
        await act("Changing the address devices use") {
            guard let token = ServerTokenStore.load(self.record.id) else { throw ServerSetupError.invalid("This Mac's access token is missing") }
            try await self.send("PATCH", "/v1/networks/\(self.record.networkID)", token: token, body: ["endpoint_host": host])
            self.record.plan.endpointHost = host
            self.onChange(self.record)
            self.notice = "New devices now reach the server at \(host):\(self.record.plan.listenPort). Devices already set up keep their address"
            self.log.info("Changed the address devices use for \(self.record.plan.networkName) to \(host)")
        }
    }

    // MARK: WireGuard port

    /// Moves the network to another UDP port, all over SSH so it works while the tunnel is down:
    /// wtd listens on the new port, the container publishes it, the firewall the setup opened
    /// follows, and this Mac's tunnel is moved to it. If the server cannot follow, wtd goes back to
    /// the old port. Other devices keep the old port until they get a new configuration.
    func setListenPort(_ port: Int, tunnels: TunnelManager) async {
        let old = record.plan.listenPort
        await act("Changing the WireGuard port") {
            let path = "/v1/networks/\(self.record.networkID)"
            let listed = try await self.root(ServerSetup.apiCommand("GET", "/v1/networks"), timeout: 60)
            let others = try WTDResponse.decode(WTDResponse.NetworksBody.self, listed.stdout).networks
                .filter { $0.id != self.record.networkID }.map(\.listenPort)
            if let problem = ServerSetup.portProblem(port, current: old, others: others) { throw ServerSetupError.invalid(problem) }
            let image = try await self.root(ServerSetup.currentImageCommand, timeout: 30).stdout
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard !image.isEmpty else { throw ServerSetupError.invalid("The installed image is not in \(ServerSetup.directory)/.env") }

            let patched = try await self.root(ServerSetup.apiCommand("PATCH", path, body: ["listen_port": port]), timeout: 60, check: false)
            _ = try WTDResponse.decode(WTDResponse.NetworkBody.self, patched.stdout)
            do {
                for command in ServerSetup.portChangeCommands(image: image, from: old, to: port, firewall: self.record.firewallOpened) {
                    try await self.root(command, timeout: 300)
                }
            } catch {
                // Back to the old port, so the devices already set up keep working.
                _ = try? await self.root(ServerSetup.apiCommand("PATCH", path, body: ["listen_port": old]), timeout: 60, check: false)
                for command in ServerSetup.portChangeCommands(image: image, from: port, to: old, firewall: self.record.firewallOpened) {
                    _ = try? await self.root(command, timeout: 300, check: false)
                }
                self.log.warning("Could not move \(self.record.plan.networkName) to UDP \(port), back on \(old): \(error.localizedDescription)")
                throw error
            }
            self.record.plan.listenPort = port
            self.onChange(self.record)
            self.log.info("Moved \(self.record.plan.networkName) on \(self.record.target.host) from UDP \(old) to \(port)")
            if let tunnel = tunnels.tunnels.first(where: { $0.name == self.record.tunnelName }) {
                let current = try ConfigStorageService().readConfig(at: URL(fileURLWithPath: tunnel.configPath))
                try await self.replaceConfig(of: tunnel, with: ClientConfigUpdate.withPort(port, in: current), current: current, tunnels: tunnels)
            }
            self.notice = "wtd now listens on UDP \(port) and this Mac is updated. Forward UDP \(port) on the router instead of \(old). Other devices cannot connect until you use Replace on each of them"
        }
    }

    /// Follows a port wtd already listens on: only this Mac changes, nothing on the server.
    func useServerPort(_ port: Int, tunnels: TunnelManager) async {
        await act("Moving this Mac to UDP \(port)") {
            if let tunnel = tunnels.tunnels.first(where: { $0.name == self.record.tunnelName }) {
                let current = try ConfigStorageService().readConfig(at: URL(fileURLWithPath: tunnel.configPath))
                try await self.replaceConfig(of: tunnel, with: ClientConfigUpdate.withPort(port, in: current), current: current, tunnels: tunnels)
            }
            self.record.plan.listenPort = port
            self.onChange(self.record)
            self.notice = "This Mac now uses UDP \(port)"
            self.log.info("This Mac follows \(self.record.plan.networkName) on \(self.record.target.host) to UDP \(port)")
        }
    }

    /// Writes `updated` into this Mac's tunnel, reconnecting it when it was on.
    private func replaceConfig(of tunnel: Tunnel, with updated: String, current: String, tunnels: TunnelManager) async throws {
        guard updated != current else { return }
        // A leg of a multi-hop chain cannot be stopped on its own: the chain restarts as a whole.
        let chain = tunnels.runningChain(containing: tunnel.id)
        let wasActive = tunnel.isActive
        if let chain {
            guard await tunnels.disconnectHopChain(chain) else {
                throw ServerSetupError.invalid("Could not disconnect the multi-hop chain of \(tunnel.name), so its configuration is unchanged")
            }
        } else if wasActive {
            _ = await tunnels.disconnectTunnel(tunnel)
        }
        if let live = tunnels.tunnels.first(where: { $0.id == tunnel.id }) {
            try await tunnels.updateTunnel(live, name: live.name, configContent: updated)
        }
        if let chain {
            await tunnels.connectHopChain(chain)
        } else if wasActive, let live = tunnels.tunnels.first(where: { $0.id == tunnel.id }) {
            await tunnels.connectTunnel(live)
        }
    }

    // MARK: Update check

    @Published private(set) var updateStatus: WTDUpdate.Status?
    @Published private(set) var checkingUpdates = false

    /// Asks the image registry for the newest wtd of this server's channel, compares it with the
    /// version wtd reports, and checks that the update can run: this app can manage that
    /// version, the server has room and reaches the registry. Only the registry is contacted
    /// from this Mac, anonymously, with no detail about the server.
    func checkForUpdates() async {
        guard record.hasSSH else { return }
        checkingUpdates = true
        defer { checkingUpdates = false }
        var status = WTDUpdate.Status()
        if case .online(let health, _) = overview { status.current = WTDVersion(health.version) }
        let source = record.image.hasPrefix("ghcr.io/") ? record.image : ServerSetup.image
        guard let repo = WTDUpdate.repository(of: source) else {
            status.checks = [.warn("This server's image does not come from ghcr.io: WireTunnels cannot look for its updates")]
            updateStatus = status
            return
        }
        do {
            let token = try await registry(URL(string: "https://ghcr.io/token?scope=repository:\(repo):pull&service=ghcr.io")!,
                                           as: WTDUpdate.RegistryToken.self, token: nil).token
            let tags = try await registry(URL(string: "https://ghcr.io/v2/\(repo)/tags/list")!, as: WTDUpdate.TagList.self, token: token).tags ?? []
            status.latest = WTDUpdate.latest(tags: tags, current: status.current)
            if status.current == nil {
                status.checks.append(.warn("Connect the tunnel so wtd can say which version it runs"))
            } else if let latest = status.latest, status.available {
                if !WTDUpdate.isSupported(latest) {
                    status.checks.append(.fail("wtd \(latest) needs a newer WireTunnels: update this app first"))
                } else {
                    status.image = "ghcr.io/\(repo)@" + (try await digest(repo: repo, tag: latest.description, token: token))
                    status.checks.append(.ok("This version of WireTunnels manages wtd \(latest)"))
                    if let out = try? await runner.run(WTDUpdate.preflightScript, timeout: 40), out.stdout.contains("end=ok") {
                        status.checks += WTDUpdate.preflightChecks(out.stdout)
                    } else {
                        status.checks.append(.warn("Could not run the checks on the server over SSH"))
                    }
                    if case .online(let health, _) = overview, health.status != "ok" {
                        status.checks.append(.warn("wtd reports a problem now. The update keeps a backup and goes back by itself if the new version does not start"))
                    }
                }
            }
        } catch {
            status.checks.append(.warn("Could not ask the image registry: \(error.localizedDescription)"))
        }
        updateStatus = status
    }

    private func registry<T: Decodable>(_ url: URL, as type: T.Type, token: String?) async throws -> T {
        var request = URLRequest(url: url, timeoutInterval: 15)
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, http.statusCode == 401 || http.statusCode == 403 || http.statusCode == 404 {
            throw ServerSetupError.invalid("the image is private or does not exist")
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    /// The tag's digest, so the update pins exactly what was checked.
    private func digest(repo: String, tag: String, token: String) async throws -> String {
        var request = URLRequest(url: URL(string: "https://ghcr.io/v2/\(repo)/manifests/\(tag)")!, timeoutInterval: 15)
        request.httpMethod = "HEAD"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                          "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"].joined(separator: ", "),
                         forHTTPHeaderField: "Accept")
        let (_, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, let d = http.value(forHTTPHeaderField: "Docker-Content-Digest"),
              d.hasPrefix("sha256:"), d.count == 71 else {
            throw ServerSetupError.invalid("the registry did not give the image's digest")
        }
        return d
    }

    // MARK: Recovery kit

    /// A sealed kit ready to be saved; the view shows the save panel and clears it.
    @Published var kitData: Data?

    /// Stops wtd for a few seconds, takes a verified backup with the encryption key, and seals
    /// both with the passphrase. The passphrase never leaves this Mac.
    func makeRecoveryKit(passphrase: String) async {
        guard passphrase.count >= RecoveryKit.minimumPassphrase else { error = RecoveryKit.Failure.weakPassphrase.localizedDescription; return }
        let label = RecoveryKitLabel(server: record.target.host, network: record.plan.networkName, created: Date())
        await act("Writing the recovery kit") {
            let out = try await self.root(ServerSetup.exportKitCommand, timeout: 300)
            guard let contents = RecoveryKit.parseExport(out.stdout) else {
                throw ServerSetupError.invalid("The server did not return a complete backup. Nothing was saved")
            }
            self.kitData = try await Task.detached { try RecoveryKit.seal(contents, label: label, passphrase: passphrase) }.value
            self.log.info("Made a recovery kit for \(self.record.target.host)")
        }
    }

    // MARK: Access requests (6.4)

    @Published private(set) var requests: [WTDAccessRequest] = []
    /// The answer code for the request just confirmed, to send back to the person who asked.
    @Published var answerCode: String?

    func loadRequests() async {
        guard let token = ServerTokenStore.load(record.id) else { return }
        if let body = try? await get("/v1/networks/\(record.networkID)/access-requests", WTDAccessRequestsBody.self, token: token) {
            requests = body.accessRequests.filter { $0.state == "pending" }.sorted { $0.createdAt > $1.createdAt }
        }
    }

    /// Registers a request code and returns the pending request it became, for the Add a device
    /// window to continue with the fingerprint. Nil when the code is not valid or wtd refused it.
    func requestFor(code text: String) async -> WTDAccessRequest? {
        guard let code = JoinRequestCode.parse(text) else {
            error = "This is not a WireTunnels request link. Ask for the one shown in WireTunnels under Join a server"
            return nil
        }
        await loadRequests()
        if let pending = requests.first(where: { $0.publicKey == code.key }) { return pending }
        await addRequest(code: text)
        return requests.first { $0.publicKey == code.key }
    }

    /// Registers the request code another Mac showed. No device exists until the fingerprint matches.
    func addRequest(code text: String) async {
        guard let code = JoinRequestCode.parse(text) else {
            error = "This is not a WireTunnels request link. Ask for the one shown in WireTunnels under Join a server"
            return
        }
        await act("Adding the request of \(code.name)") {
            guard let token = ServerTokenStore.load(self.record.id) else { throw ServerSetupError.invalid("This Mac's access token is missing") }
            try await self.send("POST", "/v1/networks/\(self.record.networkID)/access-requests", token: token,
                                body: ["name": code.name, "public_key": code.key])
        }
        await loadRequests()
    }

    /// Confirms with the fingerprint the other person read; wtd creates the device only if it
    /// matches, and refuses the request after three mismatches.
    /// What the device gets: nothing more (one of the administrator's own devices), another
    /// administrator's access, or a new or existing person's access (T8).
    enum Owner: Equatable { case myDevice, coAdministrator, newPerson(String), person(WTDPerson) }

    func confirmRequest(_ request: WTDAccessRequest, fingerprint: String, owner: Owner = .myDevice, tunnelActive: Bool) async {
        await act("Checking the fingerprint") {
            guard let token = ServerTokenStore.load(self.record.id) else { throw ServerSetupError.invalid("This Mac's access token is missing") }
            var body: [String: Any] = ["fingerprint": fingerprint]
            switch owner {
            case .myDevice: break
            case .coAdministrator: body["admin"] = true
            case .newPerson(let name): body["person_name"] = name
            case .person(let p): body["person_id"] = p.id
            }
            let data: Data
            do {
                data = try await self.send("POST", "/v1/access-requests/\(request.id)/confirm", token: token, body: body)
            } catch let error where owner == .coAdministrator && error.localizedDescription.contains("unknown field") {
                // An older wtd refuses the field before looking at the request.
                throw ServerSetupError.invalid("The wtd on this server is too old to make an administrator this way: update it from Maintenance first. The request is still waiting")
            }
            let confirmed = try WTDStatus.decoder().decode(WTDConfirmBody.self, from: data)
            var member = confirmed.member.map {
                JoinAnswerCode.Member(person: $0.person.name, token: $0.secret, tokenID: $0.token.id, networkID: self.record.networkID,
                                      serverAddress: self.record.serverAddress, peerID: confirmed.peer.id)
            }
            if let admin = confirmed.admin {
                member = JoinAnswerCode.Member(person: request.name, token: admin.secret, tokenID: admin.token.id, networkID: self.record.networkID,
                                               serverAddress: self.record.serverAddress, peerID: confirmed.peer.id, administrator: true)
            }
            self.answerCode = JoinAnswerCode(network: self.record.plan.networkName, key: request.publicKey,
                                             config: confirmed.clientConfig, member: member).text
            self.log.info("Confirmed the access request of \(request.name) on \(self.record.target.host)")
        }
        await loadRequests()
        await loadAdministrators()
        await refresh(tunnelActive: tunnelActive)
    }

    // MARK: Administrators

    /// The tokens that administer this network, as far as this Mac's own may see them: an
    /// invited administrator does not see the owners.
    @Published private(set) var administrators: [WTDToken] = []

    func loadAdministrators() async {
        guard !record.isMember, let token = ServerTokenStore.load(record.id) else { return }
        if let body = try? await get("/v1/tokens", WTDTokensBody.self, token: token) {
            administrators = WTDToken.administrators(body.tokens, network: record.networkID)
        }
    }

    /// Removes the access to manage; with `device`, also revokes the Mac it was given to, which
    /// ends its access too.
    func removeAdministrator(_ administrator: WTDToken, device: Bool, tunnelActive: Bool) async {
        guard administrator.id != record.tokenID else { return }
        await act("Removing \(administrator.name)") {
            guard let token = ServerTokenStore.load(self.record.id) else { throw ServerSetupError.invalid("This Mac's access token is missing") }
            if device, let peer = administrator.peerID {
                try await self.send("POST", "/v1/peers/\(peer)/revoke", token: token)
                self.notice = "\(administrator.name) is no longer an administrator and can no longer connect"
            } else {
                try await self.send("DELETE", "/v1/tokens/\(administrator.id)", token: token)
                self.notice = "\(administrator.name) is no longer an administrator"
            }
            self.log.info("Removed the administrator \(administrator.name) on \(self.record.target.host)")
        }
        await loadAdministrators()
        await refresh(tunnelActive: tunnelActive)
    }

    @Published private(set) var persons: [WTDPerson] = []

    func loadPersons() async {
        guard !record.isMember, let token = ServerTokenStore.load(record.id) else { return }
        if let body = try? await get("/v1/networks/\(record.networkID)/persons", WTDPersonsBody.self, token: token) {
            persons = body.persons
        }
    }

    /// Revokes every token and device of the person at once (T8).
    func disablePerson(_ person: WTDPerson, tunnelActive: Bool) async {
        await act("Disabling \(person.name)") {
            guard let token = ServerTokenStore.load(self.record.id) else { throw ServerSetupError.invalid("This Mac's access token is missing") }
            try await self.send("POST", "/v1/persons/\(person.id)/disable", token: token)
            self.notice = "\(person.name) is disabled: their devices and access are revoked"
            self.log.info("Disabled person \(person.name) on \(self.record.target.host)")
        }
        await loadPersons()
        await refresh(tunnelActive: tunnelActive)
    }

    func rejectRequest(_ request: WTDAccessRequest) async {
        await act("Rejecting \(request.name)") {
            guard let token = ServerTokenStore.load(self.record.id) else { throw ServerSetupError.invalid("This Mac's access token is missing") }
            try await self.send("POST", "/v1/access-requests/\(request.id)/reject", token: token)
        }
        await loadRequests()
    }

    // MARK: Network access

    /// Changes what the network's devices reach. wtd applies it at once; this Mac's tunnel gets
    /// its new configuration (its own private key stays in its file). Other devices need a new
    /// configuration when internet or the home network changed: the card says so and offers Replace.
    func changeAccess(_ access: ServerAccess, tunnels: TunnelManager) async {
        let old = record.plan.access
        await act("Changing what devices reach") {
            guard let token = ServerTokenStore.load(self.record.id) else {
                throw ServerSetupError.invalid("This Mac's access token for the server is missing from the Keychain")
            }
            try await self.send("PATCH", "/v1/networks/\(self.record.networkID)", token: token, body: ["access": access.json])
            self.record.plan.access = access
            self.onChange(self.record)
            self.log.info("Changed the access of \(self.record.plan.networkName) on \(self.record.target.host)")
            if !self.record.peerID.isEmpty, let tunnel = tunnels.tunnels.first(where: { $0.name == self.record.tunnelName }) {
                let data = try await self.send("GET", "/v1/peers/\(self.record.peerID)/config", token: token)
                var config = try WTDStatus.decoder().decode(WTDPeerConfigBody.self, from: data).clientConfig
                if self.record.isLocal { config = LocalServer.thisMacConfig(config, subnet: self.record.plan.subnet) }
                let current = try ConfigStorageService().readConfig(at: URL(fileURLWithPath: tunnel.configPath))
                try await self.replaceConfig(of: tunnel, with: ClientConfigUpdate.apply(config, to: current), current: current, tunnels: tunnels)
            }
            self.notice = ClientConfigUpdate.needsNewConfigs(old: old, new: access)
                ? "Saved. This Mac is updated; other devices keep their old routes until you use Replace on each of them"
                : "Saved and applied to every device"
        }
    }

    // MARK: Activity

    @Published private(set) var activityEvents: [WTDAuditEvent] = []
    @Published private(set) var activityProblem: String?

    /// wtd's audit log for this network, newest first, through the tunnel.
    func loadActivity(tunnelActive: Bool) async {
        guard tunnelActive else { activityProblem = "Connect the tunnel to read the activity"; return }
        guard let token = ServerTokenStore.load(record.id) else { activityProblem = "This Mac's access token is missing"; return }
        do {
            let events = try await get("/v1/audit?network_id=\(record.networkID)&limit=200", WTDAuditBody.self, token: token).events
            activityEvents = events.sorted { $0.at > $1.at }
            activityProblem = nil
        } catch {
            activityProblem = error.localizedDescription
        }
    }

    // MARK: Devices

    /// Suspends, resumes or revokes a device through the tunnel; wtd applies it before answering.
    func changeDevice(_ device: Device, action: String, tunnelActive: Bool) async {
        guard ["suspend", "resume", "revoke"].contains(action) else { return }
        await act(action == "revoke" ? "Revoking \(device.peer.name)" : action == "suspend" ? "Suspending \(device.peer.name)" : "Resuming \(device.peer.name)") {
            guard let token = ServerTokenStore.load(self.record.id) else {
                throw ServerSetupError.invalid("This Mac's access token for the server is missing from the Keychain")
            }
            try await self.send("POST", "/v1/peers/\(device.peer.id)/\(action)", token: token)
            self.log.info("\(action) device \(device.peer.name) on \(self.record.target.host)")
            self.notice = action == "revoke" ? "\(device.peer.name) is revoked: it can no longer connect"
                : action == "suspend" ? "\(device.peer.name) is suspended" : "\(device.peer.name) can connect again"
        }
        await refresh(tunnelActive: tunnelActive)
    }

    @discardableResult
    private func send(_ method: String, _ path: String, token: String, body: [String: Any]? = nil) async throws -> Data {
        guard let url = URL(string: "http://\(record.serverAddress):\(ServerSetup.apiPort)\(path)") else { return Data() }
        var request = URLRequest(url: url, timeoutInterval: 10)
        request.httpMethod = method
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response): (Data, URLResponse)
        try await ServerTokenChannel.require(serverAddress: record.serverAddress, tunnelName: record.tunnelName)
        do { (data, response) = try await ServerTokenChannel.session.data(for: request) }
        catch { throw ServerSetupError.invalid("wtd does not answer through the tunnel") }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            if let e = try? JSONDecoder().decode(WTDResponse.ErrorBody.self, from: data) { throw ServerSetupError.server(e.error) }
            throw ServerSetupError.server("wtd refused the request")
        }
        return data
    }

    /// Adds a device whose key pair is made on this Mac (T7: phones with the official apps, or a
    /// computer without WireTunnels). wtd receives only the public key. The returned wg-quick
    /// configuration holds the private key: the caller shows or saves it once and drops it.
    /// Nothing here keeps it, logs it or copies it.
    func addDevice(named name: String, tunnelActive: Bool) async -> String? {
        guard ServerSetup.isName(name) else { error = "The device name uses letters, digits, spaces and . _ - only (at most 64)"; return nil }
        var config: String?
        await act("Adding \(name)") {
            guard let token = ServerTokenStore.load(self.record.id) else {
                throw ServerSetupError.invalid("This Mac's access token for the server is missing from the Keychain")
            }
            let keys = DeviceKeys.generate()
            let data = try await self.send("POST", "/v1/networks/\(self.record.networkID)/peers", token: token,
                                           body: ["name": name, "public_key": keys.publicKey])
            let peer = try WTDResponse.decode(WTDResponse.PeerBody.self, String(decoding: data, as: UTF8.self))
            guard peer.clientConfig.isWellFormed else { throw ServerSetupError.invalid("wtd sent a configuration that cannot be used") }
            config = peer.clientConfig.wgQuick(privateKey: keys.privateKey)
            self.log.info("Added device \(name) (\(peer.peer.address)) on \(self.record.target.host)")
        }
        await refresh(tunnelActive: tunnelActive)
        return config
    }

    // MARK: Diagnosis

    @Published private(set) var diagnosis: [DiagnosisStep] = []

    /// Every link from this Mac to wtd, in order, each with what it found and a fix when there is one.
    func diagnose(tunnels: TunnelManager) async {
        diagnosis = record.hasSSH ? DiagnosisStep.all : DiagnosisStep.all.filter { !["ssh", "container", "port"].contains($0.id) }
        func set(_ id: String, _ result: DiagnosisStep.Result, fix: DiagnosisStep.Fix? = nil) {
            guard let i = diagnosis.firstIndex(where: { $0.id == id }) else { return }
            diagnosis[i].result = result
            diagnosis[i].fix = fix
        }
        func running(_ id: String) { set(id, .running) }

        if record.isLocal {
            running("ssh")
            if let out = try? await runner.run("docker version --format '{{.Server.Version}}'", timeout: 20), out.status == 0 {
                set("ssh", .ok("Docker Desktop \(out.stdout.trimmingCharacters(in: .whitespacesAndNewlines))"))
            } else {
                set("ssh", .fail("Docker Desktop is not running. Open it, then try again"))
                for id in ["container", "port"] { set(id, .skipped("Needs Docker Desktop")) }
            }
            if let i = diagnosis.firstIndex(where: { $0.id == "ssh" }) {
                diagnosis[i] = DiagnosisStep(id: "ssh", title: "Docker Desktop is running", result: diagnosis[i].result)
            }
        } else if record.hasSSH {
            running("ssh")
            do {
                let out = try await runner.run("true", timeout: 20)
                if out.status != 0, let problem = SSHRunner.connectionProblem(out.stderr) { throw problem }
                set("ssh", .ok("\(record.target.user)@\(record.target.host)"))
            } catch {
                set("ssh", .fail(error.localizedDescription))
                for id in ["container", "port"] { set(id, .skipped("Needs SSH")) }
            }
        }

        if case .ok = diagnosis.first(where: { $0.id == "ssh" })?.result {
            running("container")
            do {
                let out = try await root(ServerSetup.containerCommand, timeout: 60)
                container = ServerContainer.parse(out.stdout)
                if let c = container, c.isRunning {
                    set("container", c.isHealthy ? .ok(c.status) : .warn("Running, not healthy yet: \(c.status)"), fix: c.isHealthy ? nil : .restartWTD)
                } else {
                    set("container", .fail(container.map { "Stopped: \($0.status)" } ?? "No wtd container"), fix: .restartWTD)
                }
            } catch {
                set("container", needsSudoPassword ? .skipped("Needs the sudo password above") : .fail(error.localizedDescription))
            }
            running("port")
            let port = record.plan.listenPort
            let listPorts = record.isLocal
                ? "lsof -nP -iUDP 2>/dev/null | awk 'NR > 1 { print $9 }' | sed -e 's/->.*//' -ne 's/.*:\\([0-9][0-9]*\\)$/\\1/p' | sort -un"
                : "ss -Huln 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un"
            if let out = try? await runner.run(listPorts, timeout: 20) {
                let ports = Set(out.stdout.split(whereSeparator: \.isNewline).compactMap { Int($0) })
                set("port", ports.contains(port) ? .ok("UDP \(port) is open on the server")
                    : .fail("Nothing listens on UDP \(port)"), fix: ports.contains(port) ? nil : .restartWTD)
                // Docker opens its whole range of ports, so an open one may not be wtd's, and a
                // restart cannot help when wtd was moved: ask it which port it uses.
                if !needsSudoPassword,
                   let listed = try? await root(ServerSetup.apiCommand("GET", "/v1/networks"), timeout: 60),
                   let moved = WTDResponse.movedPort(networks: listed.stdout, id: record.networkID, saved: port), ports.contains(moved) {
                    set("port", .fail("wtd listens on UDP \(moved), but this Mac still uses UDP \(port)"), fix: .usePort(moved))
                }
            } else {
                set("port", .warn("Could not list the server's ports"))
            }
        }

        running("route")
        if record.isLocal {
            // The plan's address is the one for other devices: this Mac does not use it.
            set("route", .ok("This Mac is the server: it reaches wtd without leaving itself"))
        } else {
            let host = record.plan.endpointHost
            let route = await Task.detached { ServerSetup.endpointRoute(host: host) }.value
            if let warning = record.plan.routeWarnings(route).first {
                set("route", .fail(warning))
            } else if let route {
                set("route", .ok("\(route.address) through \(route.interfaceName)" + (route.throughOtherVPN ? " (another VPN)" : "")))
            } else {
                set("route", .warn("Could not find how this Mac reaches \(host)"))
            }
        }

        running("tunnel")
        let active = tunnels.tunnels.first { $0.name == record.tunnelName }?.isActive == true
        set("tunnel", record.tunnelName.isEmpty ? .fail("This Mac has no tunnel to this server")
            : active ? .ok(record.tunnelName) : .fail("\(record.tunnelName) is off"), fix: active || record.tunnelName.isEmpty ? nil : .connectTunnel)

        running("api")
        await refresh(tunnelActive: active)
        switch overview {
        case .online(let health, let devices):
            set("api", .ok("wtd \(health.version) at \(record.serverAddress)"))
            running("handshake")
            if let me = devices.first(where: \.isThisMac), let last = me.stats?.lastHandshake {
                set("handshake", me.online ? .ok("Last handshake \(last.formatted(.relative(presentation: .named)))")
                    : .warn("Last handshake \(last.formatted(.relative(presentation: .named)))"))
            } else {
                set("handshake", .warn("No handshake from this Mac yet"))
            }
        case .unreachable(let reason):
            set("api", .fail(reason + ". WireGuard traffic (UDP \(record.plan.listenPort)) may not reach the server: check the router or firewall in front of it"))
            set("handshake", .skipped("Needs the API"))
        default:
            set("api", .skipped("Needs the tunnel"))
            set("handshake", .skipped("Needs the tunnel"))
        }
    }

    // MARK: Helpers

    /// Runs a root command, learning first how sudo works for this user.
    @discardableResult
    private func root(_ command: RemoteCommand, timeout: TimeInterval, check: Bool = true) async throws -> SSHRunner.Output {
        if record.isLocal { sudo = .root }
        if sudo == nil {
            let out = try await runner.run(ServerSetup.sudoCheckScript, timeout: 30)
            if out.status != 0, let problem = SSHRunner.connectionProblem(out.stderr) { throw problem }
            if let mode = ServerSetup.sudoMode(fromCheck: out.stdout) {
                sudo = mode
            } else {
                needsSudoPassword = true
                throw ServerCardError.needsSudoPassword
            }
        }
        let out = try await runner.run(command, sudo: sudo ?? .root, timeout: timeout)
        if check, out.status != 0 {
            let detail = out.stderr.isEmpty ? out.stdout : out.stderr
            if detail.lowercased().contains("incorrect password") || detail.contains("Sorry, try again") {
                forgetSudoPassword()
                needsSudoPassword = true
                error = "The sudo password was not accepted"
                throw ServerCardError.needsSudoPassword
            }
            if ServerSetup.toolsAreOutdated(detail) { throw ServerSetupError.invalid(ServerSetup.outdatedToolsMessage) }
            throw ServerSetupError.command(command.summary, ServerSetupModel.lastLines(detail))
        }
        return out
    }

    private func act(_ title: String, _ body: @escaping @MainActor () async throws -> Void) async {
        guard activity == nil else { return }
        activity = title
        if !needsSudoPassword { error = nil }
        notice = nil
        defer { activity = nil }
        do { try await body() }
        catch ServerCardError.needsSudoPassword {
            pending = { [weak self] in await self?.act(title, body) }
        }
        catch {
            self.error = error.localizedDescription
            log.warning("Server card (\(record.target.host)): \(error.localizedDescription)")
        }
    }
}

enum ServerCardError: Error { case needsSudoPassword }
