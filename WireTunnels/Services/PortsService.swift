import Combine
import Foundation

/// Reads listening ports and Docker containers with the user's own rights. Only the processes of
/// other users and of macOS go through the helper.
nonisolated enum PortsReader {
    static let dockerPaths = [
        "\(NSHomeDirectory())/.docker/bin/docker", "/usr/local/bin/docker", "/opt/homebrew/bin/docker",
        "/Applications/Docker.app/Contents/Resources/bin/docker",
        "/Applications/OrbStack.app/Contents/MacOS/xbin/docker"
    ]

    enum Docker: Equatable, Sendable {
        case notInstalled
        /// Installed but not answering, with what it said.
        case unavailable(String)
        case running([DockerContainer])
    }

    /// Blocking. Without root, lsof lists only the current user's processes.
    static func ownSockets() -> [ListeningSocket] {
        guard let result = MeshVPNRunner.run("/usr/sbin/lsof", ListeningPortParser.lsofArguments, timeout: 10) else { return [] }
        return ProcessInspector.enrich(ListeningPortParser.parse(String(decoding: result.output, as: UTF8.self)))
    }

    /// Whether the macOS application firewall is on. Readable without root.
    static func firewallIsOn() -> Bool? {
        guard let result = MeshVPNRunner.run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"],
                                             timeout: 5) else { return nil }
        return ListeningPortParser.firewallIsOn(String(decoding: result.output, as: UTF8.self))
    }

    static var dockerPath: String? {
        dockerPaths.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    static func docker() -> Docker {
        guard let path = dockerPath else { return .notInstalled }
        guard let result = MeshVPNRunner.run(path, DockerParser.listArguments, timeout: 10) else {
            return .unavailable("Docker did not answer in time.")
        }
        let output = String(decoding: result.output, as: UTF8.self)
        guard result.exitStatus == 0 else {
            return .unavailable(String(output.trimmingCharacters(in: .whitespacesAndNewlines).prefix(300)))
        }
        return .running(DockerParser.containers(output))
    }
}

@MainActor
final class PortsManager: ObservableObject {
    @Published private(set) var sockets: [ListeningSocket] = []
    @Published private(set) var docker: PortsReader.Docker = .notInstalled
    @Published private(set) var usage: [String: DockerUsage] = [:]
    @Published private(set) var hasLoaded = false
    @Published private(set) var firewallIsOn: Bool?
    @Published private(set) var busyContainers: Set<String> = []
    @Published private(set) var busyProcesses: Set<Int32> = []
    /// Processes that were asked to quit and are still there: only these can be forced.
    @Published private(set) var stubborn: Set<Int32> = []
    @Published var errorMessage: String?
    /// Also list other users' and macOS's processes, through the helper.
    @Published var includesEveryUser = false
    @Published private(set) var everyUserError: String?

    private let commandService: WireGuardCommandService

    init(commandService: WireGuardCommandService) {
        self.commandService = commandService
    }

    var containers: [DockerContainer] {
        if case .running(let list) = docker { return list }
        return []
    }

    func refresh() async {
        let includesEveryUser = includesEveryUser
        async let own = Task.detached { PortsReader.ownSockets() }.value
        async let dockerState = Task.detached { PortsReader.docker() }.value
        async let firewall = Task.detached { PortsReader.firewallIsOn() }.value
        var found = await own
        var failure: String?
        if includesEveryUser {
            do { found = try await commandService.listListeningSockets() }
            catch { failure = error.localizedDescription }
        }
        let state = await dockerState
        let firewallState = await firewall
        if firewallIsOn != firewallState { firewallIsOn = firewallState }
        everyUserError = failure
        if sockets != found { sockets = found }
        if docker != state { docker = state }
        stubborn.formIntersection(found.map(\.pid))
        hasLoaded = true
    }

    func refreshUsage() async {
        guard case .running(let list) = docker, list.contains(where: \.isRunning),
              let path = PortsReader.dockerPath else {
            usage = [:]
            return
        }
        let result = await Task.detached { MeshVPNRunner.run(path, DockerParser.statsArguments, timeout: 15) }.value
        if let result, result.exitStatus == 0 { usage = DockerParser.usage(String(decoding: result.output, as: UTF8.self)) }
    }

    // MARK: Processes

    func isOwn(_ socket: ListeningSocket) -> Bool { socket.uid == getuid() }

    func protectedReason(_ socket: ListeningSocket) -> String? {
        ProcessTermination.protectedReason(socket, ownPIDs: [getpid()])
    }

    /// Asks the process to quit, or kills it with `force`. The list is read again first, so a PID
    /// that now belongs to another process is never signalled.
    func terminate(_ socket: ListeningSocket, force: Bool) async {
        guard !busyProcesses.contains(socket.pid) else { return }
        busyProcesses.insert(socket.pid)
        defer { busyProcesses.remove(socket.pid) }
        errorMessage = nil
        let request = TerminationRequest(pid: socket.pid, startTime: socket.startTime, port: socket.port,
                                         transport: socket.transport, force: force)
        if isOwn(socket) {
            let ownPID = getpid()
            errorMessage = await Task.detached {
                ProcessTermination.refusal(for: request, in: PortsReader.ownSockets(), ownPIDs: [ownPID])
                    ?? ProcessTermination.signal(request)
            }.value
        } else {
            do { try await commandService.terminateListeningProcess(request) }
            catch { errorMessage = error.localizedDescription }
        }
        guard errorMessage == nil else { return }
        try? await Task.sleep(for: .seconds(2))
        await refresh()
        if sockets.contains(where: { $0.pid == socket.pid && $0.startTime == socket.startTime }) {
            stubborn.insert(socket.pid)
        }
    }

    // MARK: Containers

    enum ContainerAction: String {
        case start, stop, restart
    }

    func perform(_ action: ContainerAction, on container: DockerContainer) async {
        guard !busyContainers.contains(container.id), DockerParser.isContainerID(container.id),
              let path = PortsReader.dockerPath else { return }
        busyContainers.insert(container.id)
        defer { busyContainers.remove(container.id) }
        errorMessage = nil
        let arguments = [action.rawValue, container.id]
        let result = await Task.detached { MeshVPNRunner.run(path, arguments, timeout: 60) }.value
        if result?.exitStatus != 0 {
            let said = result.map { String(decoding: $0.output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) }
            errorMessage = "Could not \(action.rawValue) \(container.name): \(said ?? "Docker did not answer in time.")"
        }
        await refresh()
    }

    /// The last 200 lines the container printed.
    func logs(of container: DockerContainer) async -> String {
        guard DockerParser.isContainerID(container.id), let path = PortsReader.dockerPath else { return "" }
        let arguments = ["logs", "--tail", "200", container.id]
        let result = await Task.detached { MeshVPNRunner.run(path, arguments, timeout: 15) }.value
        guard let result else { return "Docker did not answer in time." }
        return String(decoding: result.output, as: UTF8.self)
    }
}
