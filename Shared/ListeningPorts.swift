import Foundation
import Darwin

/// One port a process is waiting on. Shared by the app, which lists and terminates the user's own
/// processes, and by the helper, which does the same for everyone else's.
nonisolated struct ListeningSocket: Codable, Hashable, Identifiable, Sendable {
    enum Transport: String, Codable, Sendable {
        case tcp = "TCP"
        case udp = "UDP"
    }

    let transport: Transport
    /// "*" for every address, otherwise the one address, without brackets.
    let address: String
    let port: Int
    let pid: Int32
    var uid: UInt32
    var command: String
    var path: String?
    /// When the process started, in microseconds. Tells a process from a later one with the same PID.
    var startTime: UInt64

    var id: String { "\(transport.rawValue) \(address) \(port) \(pid)" }
    var isLoopbackOnly: Bool { address.hasPrefix("127.") || address == "::1" }
}

nonisolated enum ListeningPortParser {
    static let lsofArguments = ["+c0", "-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pcuPn"]

    /// Reads `socketfilterfw --getglobalstate`; nil when the answer is not understood.
    static func firewallIsOn(_ output: String) -> Bool? {
        if output.contains("(State = 0)") { return false }
        return output.contains("(State = 1)") || output.contains("(State = 2)") ? true : nil
    }

    /// Reads `lsof -F pcuPn`: one field per line, `p`, `c` and `u` for a process, then `P` and `n`
    /// for each of its sockets. Connected and unbound UDP sockets are not listening.
    static func parse(_ output: String) -> [ListeningSocket] {
        var pid: Int32 = 0
        var command = ""
        var uid: UInt32 = 0
        var transport: ListeningSocket.Transport?
        var found: [String: ListeningSocket] = [:]
        for line in output.split(separator: "\n") {
            let value = String(line.dropFirst())
            switch line.first {
            case "p":
                pid = Int32(value) ?? 0
                command = ""
                uid = 0
            case "c": command = value
            case "u": uid = UInt32(value) ?? 0
            case "f": transport = nil
            case "P": transport = ListeningSocket.Transport(rawValue: value)
            case "n":
                guard pid > 0, let transport, !value.contains("->"),
                      let colon = value.lastIndex(of: ":"),
                      let port = Int(value[value.index(after: colon)...]) else { continue }
                let address = String(value[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                let socket = ListeningSocket(transport: transport, address: address, port: port, pid: pid,
                                             uid: uid, command: command, path: nil, startTime: 0)
                found[socket.id] = socket
            default: continue
            }
        }
        return found.values.sorted { ($0.port, $0.transport.rawValue, $0.address, $0.pid)
            < ($1.port, $1.transport.rawValue, $1.address, $1.pid) }
    }
}

nonisolated enum ProcessInspector {
    struct Info: Sendable {
        let uid: UInt32
        let startTime: UInt64
        let path: String?
    }

    static func info(_ pid: Int32) -> Info? {
        var bsd = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size else { return nil }
        var buffer = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        return Info(uid: bsd.pbi_uid,
                    startTime: UInt64(bsd.pbi_start_tvsec) * 1_000_000 + UInt64(bsd.pbi_start_tvusec),
                    path: length > 0 ? String(cString: buffer) : nil)
    }

    /// Adds owner, path and start time to what lsof printed.
    static func enrich(_ sockets: [ListeningSocket]) -> [ListeningSocket] {
        var cache: [Int32: Info] = [:]
        return sockets.map { socket in
            guard let info = cache[socket.pid] ?? info(socket.pid) else { return socket }
            cache[socket.pid] = info
            var enriched = socket
            enriched.uid = info.uid
            enriched.path = info.path
            enriched.startTime = info.startTime
            return enriched
        }
    }
}

nonisolated struct TerminationRequest: Codable, Sendable {
    let pid: Int32
    let startTime: UInt64
    let port: Int
    let transport: ListeningSocket.Transport
    /// SIGKILL instead of SIGTERM: only after the process was asked to quit and did not.
    let force: Bool
}

nonisolated enum ProcessTermination {
    /// Without these macOS logs the user out, loses its security services or stops working.
    private static let essential: Set<String> = [
        "launchd", "kernel_task", "WindowServer", "loginwindow", "opendirectoryd", "securityd",
        "configd", "syslogd", "logd", "notifyd", "trustd", "tccd", "authd", "syspolicyd", "amfid",
        "kernelmanagerd"
    ]

    /// Why this process may not be terminated from the app, or nil when it may. Judged by the
    /// executable's path, which a process cannot rename the way it can its command name.
    static func protectedReason(_ socket: ListeningSocket, ownPIDs: Set<Int32>) -> String? {
        if socket.pid <= 1 { return "macOS cannot run without this process." }
        guard let path = socket.path, socket.startTime != 0 else {
            return "This process cannot be identified, so it is left alone."
        }
        let name = (path as NSString).lastPathComponent
        if essential.contains(name) { return "macOS cannot run without this process." }
        if ownPIDs.contains(socket.pid) || name == "WireTunnels" || name == "com.fmdigitech.WireTunnels.helper" {
            return "This is WireTunnels itself."
        }
        if name == "wireguard-go" || name == "amneziawg-go" {
            return "This is a VPN tunnel. Disconnect it, so its routes and DNS are removed too."
        }
        if name.hasPrefix("com.docker.") || name.hasPrefix("vpnkit") || name == "limactl" || path.contains("/OrbStack.app/") {
            return "This port belongs to Docker. Stop the container instead: terminating this process stops all of Docker."
        }
        return nil
    }

    /// Part of macOS: allowed, with a warning, since launchd usually starts it again.
    static func isSystemService(_ path: String?) -> Bool {
        guard let path else { return false }
        return ["/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/"].contains { path.hasPrefix($0) }
    }

    /// Checked against a list read just now: only a process that still listens on that port, and
    /// is the same process the user saw, is ever signalled.
    static func refusal(for request: TerminationRequest, in sockets: [ListeningSocket], ownPIDs: Set<Int32>) -> String? {
        guard let socket = sockets.first(where: {
            $0.pid == request.pid && $0.port == request.port && $0.transport == request.transport
        }) else {
            return "That process no longer listens on port \(request.port)."
        }
        guard socket.startTime == request.startTime else {
            return "The process changed since the list was read. Refresh and try again."
        }
        return protectedReason(socket, ownPIDs: ownPIDs)
    }

    /// nil on success.
    static func signal(_ request: TerminationRequest) -> String? {
        guard Darwin.kill(request.pid, request.force ? SIGKILL : SIGTERM) == 0 else {
            return "macOS refused: \(String(cString: strerror(errno)))."
        }
        return nil
    }
}
