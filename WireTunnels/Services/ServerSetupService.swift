import Combine
import Foundation

// Runs the "Server" assistant: SSH with the user's own keys (never a stored password), a
// read-only look at the machine, then the fixed install commands of ServerSetup.swift, and
// finally this Mac's own tunnel to the new server. See ROADMAP-PIATTAFORMA.md 1.2.

// MARK: - The assistant

@MainActor
final class ServerSetupModel: ObservableObject {
    enum Step: Int, CaseIterable, Comparable {
        case place, connect, checks, network, review, install, done
        static func < (a: Step, b: Step) -> Bool { a.rawValue < b.rawValue }
        var title: String {
            switch self {
            case .place: return "Where"
            case .connect: return "Connect"
            case .checks: return "Checks"
            case .network: return "Network"
            case .review: return "Review"
            case .install: return "Install"
            case .done: return "Connected"
            }
        }
    }

    struct Progress: Identifiable, Equatable {
        enum State: Equatable { case waiting, running, done, failed(String) }
        let id: Int
        let summary: String
        var state: State
    }

    @Published var step: Step = .place
    @Published var target = ServerTarget(host: "", user: "root")
    @Published var plan = ServerPlan()
    @Published var busy = false
    @Published var error: String?
    @Published var hostKeys: [SSHRunner.HostKey] = []
    /// This Mac's SSH public key, nil when it has none (then the app offers to make one).
    @Published var macKey: MacSSHKey.Public?
    @Published var macKeyLoaded = false
    /// The server refused this Mac's key: it has to be added once (password or provider console).
    @Published var serverNeedsKey = false
    /// The server's login password, only to add the key; cleared right after.
    @Published var loginPassword = ""
    @Published var probe: ServerProbe?
    @Published var openFirewall = true
    @Published var sudoPassword = ""
    @Published var progress: [Progress] = []
    @Published var record: ServerRecord?
    @Published private(set) var servers: [ServerRecord] = []
    /// What the install changed on the server, so a failed install can be taken back.
    @Published private(set) var canUndo = false
    /// The server saved by the install under way, also when a later step fails.
    private var savedID: UUID?
    /// A recovery kit to restore instead of creating a new network, opened with its passphrase.
    @Published var restoreKit: RecoveryKitContents?
    @Published var restoreLabel: RecoveryKitLabel?

    /// The networks of an installation found on the server, when the user adds it rather than
    /// installing a new one (several networks: the user picks one).
    @Published var existingNetworks: [WTDNetworkDetail] = []

    private let store = RecoverableJSONStore<[ServerRecord]>(
        file: AppPaths.userMetadataDir.appendingPathComponent("servers.json"), emptyValue: [])
    private let log = LogService.shared

    init() { servers = (try? store.load()) ?? [] }

    var runner: SSHRunner { SSHRunner(target: target) }

    var checks: [ServerCheck] { probe?.checks(plan: plan) ?? [] }
    var blockers: [ServerCheck] { checks.filter { $0.level == .blocker } }

    var sudoMode: SudoMode {
        if target.isLocal { return .root }
        if probe?.helper == true { return .helper }
        switch probe?.sudo {
        case "root": return .root
        case "passwordless": return .passwordless
        default: return .password(sudoPassword)
        }
    }

    var needsSudoPassword: Bool { !target.isLocal && probe?.helper != true && probe?.sudo == "password" }

    var firewallToOpen: String? {
        guard openFirewall, case .openFirewall(let name)? = checks.first(where: { $0.id == "firewall" })?.fix else { return nil }
        return name
    }

    // MARK: Steps

    /// This Mac as the server: no connection to make, straight to the checks.
    func useThisMac() async {
        target = .thisMac
        probe = nil
        await recheck()
    }

    /// Connects, or asks to confirm the server's identity on the first connection.
    func connect() async {
        await work {
            do {
                try await self.checksOrKeyRequest()
            } catch ServerSetupError.hostKeyUnknown {
                self.hostKeys = try await self.runner.scanHostKeys()
            }
        }
    }

    func trustHostKeys() async {
        await work {
            try self.runner.trust(self.hostKeys)
            self.log.info("Trusted the SSH host key of \(self.target.host): \(self.hostKeys.first?.fingerprint ?? "")")
            self.hostKeys = []
            try await self.checksOrKeyRequest()
        }
    }

    /// Runs the checks, or asks for this Mac's key to be added when the server refuses it.
    private func checksOrKeyRequest() async throws {
        do {
            try await runChecks()
            serverNeedsKey = false
        } catch ServerSetupError.authRefused {
            serverNeedsKey = true
        }
    }

    func loadMacKey() async {
        macKey = await MacSSHKey.current()
        macKeyLoaded = true
    }

    func createMacKey() async {
        await work {
            self.macKey = try await MacSSHKey.create(comment: "WireTunnels on \(self.plan.deviceName)")
            self.log.info("Created the SSH key \(MacSSHKey.appKey.path): \(self.macKey?.fingerprint ?? "")")
        }
    }

    /// Logs in once with the server password to add this Mac's key, then continues with the key.
    func installMacKey() async {
        await work {
            guard let key = self.macKey else { throw ServerSetupError.invalid("This Mac has no SSH key yet") }
            let password = self.loginPassword
            self.loginPassword = ""
            try await self.runner.installPublicKey(key, password: password)
            self.log.info("Added this Mac's SSH key to \(self.target.user)@\(self.target.host)")
            try await self.checksOrKeyRequest()
            if self.serverNeedsKey {
                throw ServerSetupError.ssh("The key was added, but the server still refuses it. Its SSH settings may not allow keys for \(self.target.user)")
            }
        }
    }

    func recheck() async { await work { try await self.runChecks() } }

    /// Installs Docker Engine and Compose from Docker's own repository (install-docker.sh), then
    /// runs the checks again.
    func installDocker() async {
        if needsSudoPassword && sudoPassword.isEmpty {
            error = "Type the sudo password below first, then install Docker"
            return
        }
        let sudo = sudoMode
        await work {
            let out = try await self.runner.run(ServerSetup.installDockerCommand, sudo: sudo, timeout: 900)
            guard out.status == 0, out.stdout.contains("docker=ok") else {
                throw ServerSetupError.invalid(ServerSetup.explainDockerInstall(status: out.status, output: out.stdout + "\n" + out.stderr))
            }
            self.log.info("Installed Docker on \(self.target.host)")
            try await self.runChecks()
        }
    }

    // MARK: The dedicated user

    /// What the user types in the "dedicated user" window. Passwords stay in memory only.
    struct DedicatedSetup: Equatable {
        var adminUser = "root"
        var loginPassword = ""
        /// Found after the first login: how this administrator becomes root.
        var elevation: DedicatedUser.Elevation?
        /// sudo: the administrator's password; su: root's password.
        var elevationPassword = ""
    }

    @Published var dedicated = DedicatedSetup()
    @Published var showsDedicatedSheet = false

    private var adminRunner: SSHRunner {
        SSHRunner(target: ServerTarget(host: target.host, port: target.port, user: dedicated.adminUser))
    }

    /// First login with the administrator's password: finds out whether it is root, has sudo, or needs su.
    func dedicatedCheck() async {
        await work {
            do {
                let out = try await self.adminRunner.runWithPassword(DedicatedUser.elevationCheck, password: self.dedicated.loginPassword,
                                                                     stdin: nil, timeout: 30)
                guard out.status == 0, let elevation = DedicatedUser.elevation(from: out.stdout) else {
                    throw ServerSetupError.invalid("The server did not answer as expected: " + Self.lastLines(out.stderr))
                }
                self.dedicated.elevation = elevation
            } catch ServerSetupError.hostKeyUnknown {
                try await self.askHostKeyFirst()
            }
        }
    }

    /// Creates the wiretunnels user with this Mac's key, wtctl and its one sudo rule, then goes on
    /// with the assistant as that user.
    func createDedicatedUser() async {
        guard let elevation = dedicated.elevation else { return }
        await work {
            if self.macKey == nil { self.macKey = try await MacSSHKey.create(comment: "WireTunnels on \(self.plan.deviceName)") }
            guard let key = self.macKey, let script = DedicatedUser.setupScript(publicKey: key.line) else {
                throw ServerSetupError.invalid("This Mac's public key is not in a format the server accepts")
            }
            let (command, stdin, tty) = DedicatedUser.command(elevation, script: script, password: self.dedicated.elevationPassword)
            let out: SSHRunner.Output
            do {
                out = try await self.adminRunner.runWithPassword(command, password: self.dedicated.loginPassword, stdin: stdin,
                                                                 tty: tty, timeout: 600)
            } catch ServerSetupError.hostKeyUnknown {
                try await self.askHostKeyFirst()
                return
            }
            let text = DedicatedUser.redact(out.stdout + "\n" + out.stderr, [self.dedicated.loginPassword, self.dedicated.elevationPassword])
            guard out.status == 0, text.contains("setup=ok") else {
                throw ServerSetupError.invalid(DedicatedUser.explain(status: out.status, output: text))
            }
            self.log.info("Created the \(DedicatedUser.name) user on \(self.target.host)")
            self.dedicated = DedicatedSetup()
            self.showsDedicatedSheet = false
            self.target.user = DedicatedUser.name
            self.serverNeedsKey = false
            try await self.checksOrKeyRequest()
        }
    }

    func cancelDedicatedUser() {
        dedicated = DedicatedSetup()
        showsDedicatedSheet = false
        error = nil
    }

    /// An unknown server: its identity is confirmed in the Connect step before any password is sent.
    private func askHostKeyFirst() async throws {
        hostKeys = try await runner.scanHostKeys()
        showsDedicatedSheet = false
        throw ServerSetupError.invalid("Confirm the server's identity first, then create the user again")
    }

    /// Removes an installation this Mac does not know (one that stopped half way, or one set up
    /// from another Mac), so the assistant can start again. Asked for and confirmed by the user.
    func removeExisting() async {
        if needsSudoPassword && sudoPassword.isEmpty {
            error = "Type the sudo password below first, then remove the installation"
            return
        }
        let sudo = sudoMode
        let firewall = probe?.firewall
        await work {
            for command in ServerSetup.removeCommands(plan: self.plan, firewall: firewall) {
                let out = try await self.runner.run(command, sudo: sudo, timeout: 300)
                guard out.status == 0 else { throw ServerSetupError.command(command.summary, Self.lastLines(out.stderr)) }
            }
            self.log.info("Removed an existing wtd installation from \(self.target.host)")
            try await self.runChecks()
        }
    }

    private func runChecks() async throws {
        let out = try await runner.run(target.isLocal ? LocalServer.probeScript : ServerSetup.probeScript, timeout: 40)
        if !target.isLocal, out.status != 0, let problem = SSHRunner.connectionProblem(out.stderr) { throw problem }
        probe = ServerProbe.parse(out.stdout)
        if plan.endpointHost.isEmpty { plan.endpointHost = target.isLocal ? probe?.lanIP ?? "" : target.host }
        if plan.access.homePrefixes.isEmpty, let lan = probe?.lanPrefix { plan.access.homePrefixes = [lan] }
        step = .checks
    }

    /// Installs wtd, creates the network and this Mac's device, then connects this Mac.
    func install(tunnels: TunnelManager) async {
        guard plan.problem == nil else { error = plan.problem; return }
        let image = ServerSetup.image
        let commands = ServerSetup.installCommands(plan: plan, image: image, updateScript: ServerSetup.updateScript,
                                                   openFirewall: firewallToOpen)
        var titles = commands.map { target.isLocal ? LocalServer.localize($0.summary) : $0.summary }
        let kit = restoreKit
        titles += ["Wait until wtd is healthy",
                   kit == nil ? "Create the network \(plan.networkName)" : "Restore \(restoreLabel?.network ?? "the network") from the recovery kit",
                   "Create this Mac's access token",
                   "Add \(plan.deviceName)", "Connect \(plan.deviceName)"]
        progress = titles.enumerated().map { Progress(id: $0.offset, summary: $0.element, state: .waiting) }
        step = .install
        canUndo = true
        let sudo = sudoMode
        await work {
            var index = 0
            var saved: ServerRecord?
            do {
                for command in commands {
                    self.progress[index].state = .running
                    let out = try await self.runner.run(command, sudo: sudo, timeout: 600)
                    guard out.status == 0 else {
                        let detail = out.stderr.isEmpty ? out.stdout : out.stderr
                        throw ServerSetup.explain(command: command.summary, output: detail, image: image)
                            ?? ServerSetupError.command(command.summary, Self.lastLines(detail))
                    }
                    self.progress[index].state = .done; index += 1
                }
                self.progress[index].state = .running
                try await self.waitHealthy(sudo: sudo)
                self.progress[index].state = .done; index += 1

                self.progress[index].state = .running
                if let kit {
                    // The kit's data replaces the empty store; this Mac then joins the restored network.
                    let out = try await self.runner.run(ServerSetup.importKitCommand(kit), sudo: sudo, timeout: 300)
                    guard out.status == 0, out.stdout.contains("restore=ok") else {
                        throw ServerSetupError.command("Restore the recovery kit", Self.lastLines(out.stderr.isEmpty ? out.stdout : out.stderr))
                    }
                    try await self.waitHealthy(sudo: sudo)
                    let networks = try await self.api(sudo, "GET", "/v1/networks", WTDResponse.NetworksBody.self, body: nil).networks
                    guard let restored = networks.first(where: { $0.name == self.restoreLabel?.network }) ?? networks.first else {
                        throw ServerSetupError.invalid("The recovery kit holds no network")
                    }
                    // The kit's network keeps its UDP port: the container and the firewall follow it.
                    let published = networks.map(\.listenPort).min() ?? restored.listenPort
                    let chosen = self.plan.listenPort
                    let address = ServerSetup.restoredEndpoint(inKit: restored.endpointHost, entered: self.plan.endpointHost,
                                                               newServer: self.target.isLocal ? self.plan.endpointHost : self.target.host, oldServer: self.restoreLabel?.server)
                    self.plan = restored.plan(deviceName: self.plan.deviceName)
                    if published != chosen {
                        let current = try await self.runner.run(ServerSetup.currentImageCommand, sudo: sudo, timeout: 30)
                            .stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !current.isEmpty else { throw ServerSetupError.invalid("The installed image is not in \(ServerSetup.directory)/.env") }
                        for command in ServerSetup.portChangeCommands(image: current, from: chosen, to: published, firewall: self.firewallToOpen) {
                            let out = try await self.runner.run(command, sudo: sudo, timeout: 300)
                            guard out.status == 0 else { throw ServerSetupError.command(command.summary, Self.lastLines(out.stderr)) }
                        }
                        try await self.waitHealthy(sudo: sudo)
                    }
                    // Devices already set up keep the address they have; this Mac and new ones get this one.
                    if address != restored.endpointHost {
                        _ = try await self.api(sudo, "PATCH", "/v1/networks/\(restored.id)", WTDResponse.NetworkBody.self,
                                               body: ["endpoint_host": address])
                        self.plan.endpointHost = address
                        self.log.info("The restored network now hands out \(address) instead of \(restored.endpointHost)")
                    }
                    self.progress[index].state = .done; index += 1
                    try await self.addThisMac(network: restored.network, sudo: sudo, image: image, firewall: self.firewallToOpen,
                                              tunnels: tunnels, index: &index, saved: &saved)
                    self.restoreKit = nil
                    self.restoreLabel = nil
                    self.log.info("Restored \(restored.name) on \(self.target.host) from a recovery kit")
                    return
                }
                let network = try await self.api(sudo, "POST", "/v1/networks", WTDResponse.NetworkBody.self, body: [
                    "name": self.plan.networkName, "subnet": self.plan.subnet, "listen_port": self.plan.listenPort,
                    "endpoint_host": self.plan.endpointHost, "dns": self.plan.dns, "access": self.plan.access.json,
                ]).network
                self.progress[index].state = .done; index += 1

                try await self.addThisMac(network: network, sudo: sudo, image: image, firewall: self.firewallToOpen,
                                          tunnels: tunnels, index: &index, saved: &saved)
                self.log.info("Server set up on \(self.target.host): network \(network.name), device \(self.plan.deviceName)")
            } catch {
                if index < self.progress.count { self.progress[index].state = .failed(error.localizedDescription) }
                if saved != nil {
                    saved?.setupIssue = error.localizedDescription
                    self.keep(saved)
                }
                throw error
            }
        }
    }

    /// Reads the networks of the installation found on the server. With one network the Mac is
    /// added at once; with several the user picks one first.
    func findExisting(tunnels: TunnelManager) async {
        if needsSudoPassword && sudoPassword.isEmpty {
            error = "Type the sudo password below first"
            return
        }
        let sudo = sudoMode
        await work {
            let networks = try await self.api(sudo, "GET", "/v1/networks", WTDResponse.NetworksBody.self, body: nil).networks
                .filter { $0.state != "deleted" }
            guard !networks.isEmpty else {
                throw ServerSetupError.invalid("wtd is installed on \(self.target.host) but has no network yet. Remove it and set it up again")
            }
            self.existingNetworks = networks
        }
        if existingNetworks.count == 1, let only = existingNetworks.first { await addExisting(only, tunnels: tunnels) }
    }

    /// Adds this Mac to a network of an installation that is already there (set up by another
    /// Mac, or an install that stopped before saving it): its own owner token, device and tunnel.
    /// Nothing that exists on the server is changed, and a failure never removes it.
    func addExisting(_ network: WTDNetworkDetail, tunnels: TunnelManager) async {
        let deviceName = plan.deviceName
        plan = network.plan(deviceName: deviceName)
        let titles = ["Read the installed version", "Create this Mac's access token", "Add \(deviceName)", "Connect \(deviceName)"]
        progress = titles.enumerated().map { Progress(id: $0.offset, summary: $0.element, state: .waiting) }
        step = .install
        canUndo = false
        let sudo = sudoMode
        let firewall = probe?.firewall
        await work {
            var index = 0
            var saved: ServerRecord?
            do {
                self.progress[index].state = .running
                let out = try await self.runner.run(ServerSetup.currentImageCommand, sudo: sudo, timeout: 60)
                let image = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                self.progress[index].state = .done; index += 1
                try await self.addThisMac(network: network.network, sudo: sudo, image: ServerSetup.isImage(image) ? image : "unknown",
                                          firewall: firewall, tunnels: tunnels, index: &index, saved: &saved)
                self.existingNetworks = []
                self.log.info("Added the existing server \(self.target.host) (network \(network.name)) to this Mac")
            } catch {
                if index < self.progress.count { self.progress[index].state = .failed(error.localizedDescription) }
                if saved != nil {
                    saved?.setupIssue = error.localizedDescription
                    self.keep(saved)
                }
                throw error
            }
        }
    }

    /// The steps shared by a new install and an existing server: this Mac's owner token, its
    /// device (the private key made here), the tunnel, and the API reached through it. The server
    /// is saved as soon as the token exists, so it shows even if a later step fails.
    private func addThisMac(network: WTDNetwork, sudo: SudoMode, image: String, firewall: String?, tunnels: TunnelManager,
                    index: inout Int, saved: inout ServerRecord?) async throws {
        self.progress[index].state = .running
        let recordID = UUID()
        let token = try await self.api(sudo, "POST", "/v1/tokens", WTDResponse.TokenBody.self, body: [
            "name": "WireTunnels on \(self.plan.deviceName)", "owner": true, "expires_in_days": 365,
        ])
        try ServerTokenStore.save(token.secret, for: recordID)
        // From here the server exists: save it, so it shows even if a later step fails.
        saved = ServerRecord(id: recordID, target: self.target, plan: self.plan, networkID: network.id,
                             serverAddress: network.serverAddress, peerID: "", tunnelName: "",
                             tokenID: token.token.id, image: image, firewallOpened: firewall,
                             setupIssue: "This Mac was not added to the server yet")
        self.keep(saved)
        self.progress[index].state = .done; index += 1

        self.progress[index].state = .running
        let keys = DeviceKeys.generate()
        let peer = try await self.api(sudo, "POST", "/v1/networks/\(network.id)/peers", WTDResponse.PeerBody.self,
                                      body: ["name": self.plan.deviceName, "public_key": keys.publicKey])
        let tunnelName = ConfigStorageService.displayName(
            for: Self.tunnelName(for: self.plan.networkName, existing: tunnels.tunnels.map(\.name)))
        guard peer.clientConfig.isWellFormed else { throw ServerSetupError.invalid("wtd sent a configuration that cannot be used") }
        let config = self.target.isLocal ? LocalServer.thisMacConfig(peer.clientConfig, subnet: network.subnet) : peer.clientConfig
        try await tunnels.createTunnel(name: tunnelName, configContent: config.wgQuick(privateKey: keys.privateKey))
        saved?.peerID = peer.peer.id
        saved?.tunnelName = tunnelName
        saved?.setupIssue = "This Mac did not connect to the server yet"
        self.keep(saved)
        self.progress[index].state = .done; index += 1

        self.progress[index].state = .running
        guard let tunnel = tunnels.tunnels.first(where: { $0.name == tunnelName }) else {
            throw ServerSetupError.invalid("The tunnel \(tunnelName) was not saved")
        }
        await tunnels.connectTunnel(tunnel)
        try await self.waitForAPI(address: network.serverAddress, token: token.secret, tunnelName: tunnelName)
        self.progress[index].state = .done; index += 1

        saved?.setupIssue = nil
        self.keep(saved)
        self.record = saved
        self.canUndo = false
        self.sudoPassword = ""
        self.step = .done
    }

    /// Removes what the install put on the server (after a failure, or on request).
    func undo(tunnels: TunnelManager) async {
        let sudo = sudoMode
        let firewall = firewallToOpen
        await work {
            for command in ServerSetup.removeCommands(plan: self.plan, firewall: firewall) {
                let out = try await self.runner.run(command, sudo: sudo, timeout: 300)
                guard out.status == 0 else { throw ServerSetupError.command(command.summary, Self.lastLines(out.stderr)) }
            }
            // This Mac's side of the stopped install: its tunnel, token and saved server.
            if let id = self.savedID, let saved = self.servers.first(where: { $0.id == id }) {
                if let tunnel = tunnels.tunnels.first(where: { $0.name == saved.tunnelName }), !saved.tunnelName.isEmpty {
                    if tunnel.isActive { _ = await tunnels.disconnectTunnel(tunnel) }
                    if let live = tunnels.tunnels.first(where: { $0.id == tunnel.id }) { tunnels.deleteTunnel(live) }
                }
                ServerTokenStore.delete(id)
                self.forget(saved)
            }
            self.savedID = nil
            self.canUndo = false
            self.progress = []
            self.log.info("Removed the wtd installation from \(self.target.host)")
            try await self.runChecks()
        }
    }

    /// The server the install under way saved, if it got that far.
    var savedServer: ServerRecord? { savedID.flatMap { id in servers.first { $0.id == id } } }

    /// Adds or replaces the install's server and writes servers.json.
    private func keep(_ record: ServerRecord?) {
        guard let record else { return }
        savedID = record.id
        if let index = servers.firstIndex(where: { $0.id == record.id }) { servers[index] = record } else { servers.append(record) }
        do { try store.save(servers) } catch { log.warning("Unable to save servers: \(error.localizedDescription)") }
    }

    /// Saves a server's record after the card changed it (for example, a new image).
    func save(_ record: ServerRecord) {
        guard let index = servers.firstIndex(where: { $0.id == record.id }) else { return }
        servers[index] = record
        do { try store.save(servers) } catch { log.warning("Unable to save servers: \(error.localizedDescription)") }
    }

    /// Saves a server this Mac joined as a person's device (T8).
    func addJoined(_ record: ServerRecord) {
        servers.append(record)
        do { try store.save(servers) } catch { log.warning("Unable to save servers: \(error.localizedDescription)") }
    }

    /// Forgets a server on this Mac, after it was uninstalled or is gone.
    func forget(_ record: ServerRecord) {
        servers.removeAll { $0.id == record.id }
        if self.record?.id == record.id { self.record = nil }
        do { try store.save(servers) } catch { log.warning("Unable to save servers: \(error.localizedDescription)") }
    }

    func startOver() {
        step = .place
        if target.isLocal { target = ServerTarget(host: "", user: "root") }
        savedID = nil
        existingNetworks = []
        restoreKit = nil
        restoreLabel = nil
        probe = nil
        hostKeys = []
        progress = []
        record = nil
        error = nil
        sudoPassword = ""
        loginPassword = ""
        serverNeedsKey = false
        plan = ServerPlan()
    }

    // MARK: Helpers

    private func waitHealthy(sudo: SudoMode) async throws {
        var last = ""
        for _ in 0..<45 {
            let out = try await runner.run(ServerSetup.healthCommand, sudo: sudo, timeout: 30)
            last = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if out.status == 0, last.hasPrefix("ok") { return }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
        throw ServerSetupError.notHealthy(last.isEmpty ? "no answer" : last)
    }

    private func api<T: Decodable>(_ sudo: SudoMode, _ method: String, _ path: String, _ type: T.Type, body: [String: Any]?) async throws -> T {
        let out = try await runner.run(ServerSetup.apiCommand(method, path, body: body), sudo: sudo, timeout: 60)
        return try WTDResponse.decode(type, out.stdout)
    }

    /// Through the new tunnel, with the new token: proves the whole path works.
    private func waitForAPI(address: String, token: String, tunnelName: String) async throws {
        guard let url = URL(string: "http://\(address):\(ServerSetup.apiPort)/v1/whoami") else { return }
        var request = URLRequest(url: url, timeoutInterval: 4)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        var last = "no answer"
        for _ in 0..<15 {
            do {
                try await ServerTokenChannel.require(serverAddress: address, tunnelName: tunnelName)
                if let (_, response) = try? await ServerTokenChannel.session.data(for: request), let http = response as? HTTPURLResponse {
                    if http.statusCode == 200 { return }
                    last = "HTTP \(http.statusCode)"
                }
            } catch {
                last = "the tunnel is not up"
            }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
        if last == "the tunnel is not up" {
            throw ServerSetupError.invalid("This Mac's tunnel to the server did not come up. Connect it from the dashboard and check its error")
        }
        throw ServerSetupError.invalid("The tunnel is up, but the server does not answer through it (\(last)). WireGuard traffic (UDP \(plan.listenPort)) does not reach \(plan.endpointHost): from outside the server's network, open that port on its router or firewall; if this Mac reaches the server through another VPN, turn off internet through the server")
    }

    private func work(_ body: @escaping @MainActor () async throws -> Void) async {
        busy = true
        error = nil
        defer { busy = false }
        do { try await body() } catch {
            self.error = error.localizedDescription
            log.warning("Server setup: \(error.localizedDescription)")
        }
    }

    static func lastLines(_ text: String) -> String {
        let lines = text.split(whereSeparator: \.isNewline).suffix(3)
        return lines.isEmpty ? "no details" : lines.joined(separator: " ")
    }

    /// Takes an administrator's answer for a request made on this Mac: creates the tunnel with
    /// this Mac's own key, keeps the access it brings and connects. Returns the network's name.
    static func join(_ code: JoinAnswerCode, pending: PendingJoinStore.Pending, tunnels: TunnelManager,
                     onMember: (ServerRecord) -> Void) async throws -> String {
        let tunnelName = ConfigStorageService.displayName(for: Self.tunnelName(for: code.network, existing: tunnels.tunnels.map(\.name)))
        try await tunnels.createTunnel(name: tunnelName, configContent: code.clientConfig.wgQuick(privateKey: pending.privateKey))
        // One request at a time: older ones are superseded by this answer.
        PendingJoinStore.deleteAll()
        if let member = code.member {
            var plan = ServerPlan()
            plan.networkName = code.network
            let endpoint = code.config.endpoint
            plan.endpointHost = endpoint.split(separator: ":").dropLast().joined(separator: ":")
            plan.listenPort = Int(endpoint.split(separator: ":").last ?? "") ?? plan.listenPort
            plan.deviceName = pending.name
            let record = ServerRecord(target: ServerTarget(host: plan.endpointHost, user: ""), plan: plan, networkID: member.networkID,
                                      serverAddress: member.serverAddress, peerID: member.peerID, tunnelName: tunnelName,
                                      tokenID: member.tokenID, image: "", firewallOpened: nil,
                                      memberOf: member.administrator == true ? nil : member.person,
                                      invitedAdministrator: member.administrator)
            try ServerTokenStore.save(member.token, for: record.id)
            onMember(record)
        }
        if let tunnel = tunnels.tunnels.first(where: { $0.name == tunnelName }) { await tunnels.connectTunnel(tunnel) }
        return code.network
    }

    static func tunnelName(for network: String, existing: [String]) -> String {
        let base = network
        var name = base
        var n = 2
        while existing.contains(name) { name = "\(base) \(n)"; n += 1 }
        return name
    }
}
