import Foundation

/// A container as `docker ps` describes it.
nonisolated struct DockerContainer: Identifiable, Equatable, Sendable {
    /// One published range, e.g. "0.0.0.0:8080->80/tcp".
    struct Port: Equatable, Hashable, Sendable {
        let address: String
        let hostPorts: ClosedRange<Int>
        let containerPorts: String
        let transport: String

        var isLoopbackOnly: Bool { address.hasPrefix("127.") || address == "::1" }

        var label: String {
            let host = hostPorts.count == 1 ? "\(hostPorts.lowerBound)" : "\(hostPorts.lowerBound)-\(hostPorts.upperBound)"
            return "\(host) → \(containerPorts)/\(transport)"
        }
    }

    let id: String
    let name: String
    let image: String
    /// "running", "exited", "paused", "restarting", "created" or "dead".
    let state: String
    let status: String
    let ports: [Port]
    let composeProject: String?

    var isRunning: Bool { state == "running" || state == "restarting" || state == "paused" }
}

nonisolated struct DockerUsage: Equatable, Sendable {
    let cpu: String
    let memory: String
}

nonisolated enum DockerParser {
    static let listArguments = ["ps", "--all", "--no-trunc", "--format", "{{json .}}"]
    static let statsArguments = ["stats", "--no-stream", "--no-trunc", "--format", "{{json .}}"]

    /// One JSON object per line; a line that is not one (a warning, say) is skipped.
    private static func objects(_ output: String) -> [[String: Any]] {
        output.split(separator: "\n").compactMap {
            try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any]
        }
    }

    static func containers(_ output: String) -> [DockerContainer] {
        objects(output).compactMap { object in
            guard let id = object["ID"] as? String, isContainerID(id) else { return nil }
            let labels = (object["Labels"] as? String ?? "").split(separator: ",")
            let project = labels.first { $0.hasPrefix("com.docker.compose.project=") }
                .map { String($0.dropFirst("com.docker.compose.project=".count)) }
            return DockerContainer(id: id, name: object["Names"] as? String ?? String(id.prefix(12)),
                                   image: object["Image"] as? String ?? "", state: object["State"] as? String ?? "",
                                   status: object["Status"] as? String ?? "",
                                   ports: ports(object["Ports"] as? String ?? ""), composeProject: project)
        }.sorted { ($0.isRunning ? 0 : 1, $0.name) < ($1.isRunning ? 0 : 1, $1.name) }
    }

    /// Published ports only: "5432/tcp" is open inside Docker, not on this Mac.
    static func ports(_ text: String) -> [DockerContainer.Port] {
        var seen = Set<DockerContainer.Port>()
        return text.components(separatedBy: ", ").compactMap { entry -> DockerContainer.Port? in
            let sides = entry.components(separatedBy: "->")
            guard sides.count == 2, let colon = sides[0].lastIndex(of: ":") else { return nil }
            let address = String(sides[0][..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let bounds = sides[0][sides[0].index(after: colon)...].split(separator: "-").compactMap { Int($0) }
            let inside = sides[1].split(separator: "/")
            guard let first = bounds.first, let last = bounds.last, first <= last, inside.count == 2 else { return nil }
            return DockerContainer.Port(address: address, hostPorts: first...last,
                                        containerPorts: String(inside[0]), transport: String(inside[1]))
        }.filter { seen.insert($0).inserted }
    }

    static func usage(_ output: String) -> [String: DockerUsage] {
        var result: [String: DockerUsage] = [:]
        for object in objects(output) {
            guard let id = object["ID"] as? String else { continue }
            result[id] = DockerUsage(cpu: object["CPUPerc"] as? String ?? "–", memory: object["MemUsage"] as? String ?? "–")
        }
        return result
    }

    /// Only ids Docker itself printed are ever passed back to it.
    static func isContainerID(_ value: String) -> Bool {
        (12...64).contains(value.count) && value.allSatisfy { $0.isHexDigit }
    }

    /// The running container that publishes this port of the Mac.
    static func container(publishing port: Int, transport: ListeningSocket.Transport,
                          in containers: [DockerContainer]) -> DockerContainer? {
        containers.first { container in
            container.isRunning && container.ports.contains {
                $0.transport == transport.rawValue.lowercased() && $0.hostPorts.contains(port)
            }
        }
    }
}
