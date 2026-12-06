import Foundation

// The pure part of the Server card (ROADMAP-PIATTAFORMA.md 1.3): the fixed maintenance commands
// sent over SSH, wtd's answers read through the tunnel, and its log lines made readable.

nonisolated extension ServerSetup {
    /// Prints how root commands can run for this user: root, passwordless or password.
    static let sudoCheckScript =
        "if [ -x \(RemoteCommand.wtctlPath) ] && sudo -n \(RemoteCommand.wtctlPath) version >/dev/null 2>&1; then echo helper; "
        + "elif [ \"$(id -u)\" = 0 ]; then echo root; elif sudo -n true 2>/dev/null; then echo passwordless; else echo password; fi"

    static func sudoMode(fromCheck output: String) -> SudoMode? {
        switch output.trimmingCharacters(in: .whitespacesAndNewlines) {
        case "helper": return .helper
        case "root": return .root
        case "passwordless": return .passwordless
        default: return nil
        }
    }

    /// The dedicated user's wtctl says which version it is.
    static let toolsVersionCommand = RemoteCommand(summary: "Read the version of the server tools",
        script: "false", helper: ["version"])

    static func toolsOutdated(_ versionOutput: String) -> Bool {
        Int(versionOutput.trimmingCharacters(in: .whitespacesAndNewlines)).map { $0 < wtctlVersion } ?? false
    }

    static let containerCommand = RemoteCommand(summary: "Read wtd's container state",
        script: "cd \(quote(directory)) && docker compose ps -a --format '{{.State}}|{{.Status}}|{{.Image}}' wtd", helper: ["status"])

    static let restartCommand = RemoteCommand(summary: "Restart wtd",
        script: "cd \(quote(directory)) && docker compose restart wtd", helper: ["restart"])

    static func logsCommand(lines: Int) -> RemoteCommand {
        RemoteCommand(summary: "Read wtd's log",
            script: "cd \(quote(directory)) && docker compose logs --no-color --no-log-prefix --tail \(max(1, min(lines, 2000))) wtd 2>&1",
            helper: ["logs", String(max(1, min(lines, 2000)))])
    }

    /// wtd-update.sh: signature check, backup, new image, automatic rollback. The server's copies
    /// of the scripts are replaced first: an installation may be older than the check. Nil for an
    /// image reference it refuses.
    static func updateCommand(image: String) -> RemoteCommand? {
        guard isImage(image) else { return nil }
        return RemoteCommand(summary: "Update wtd to \(image)",
            script: """
            cd \(quote(directory)) || exit 1
            umask 077
            cat > \(verifyScriptName) <<'__WIRETUNNELS_VERIFY__'
            \(verifyScript)__WIRETUNNELS_VERIFY__
            cat > \(updateScriptName) <<'__WIRETUNNELS_UPDATE__'
            \(updateScript)__WIRETUNNELS_UPDATE__
            chmod 700 \(verifyScriptName) \(updateScriptName) && ./\(updateScriptName) \(quote(image))
            """, helper: ["update", image])
    }

    /// Docker Engine and Compose from Docker's own repository (install-docker.sh, key checked by
    /// fingerprint). Up to a few minutes on a slow server.
    static let installDockerCommand = RemoteCommand(summary: "Install Docker", script: installDockerScript, helper: ["install-docker"])

    /// install-docker.sh's exit codes, explained.
    static func explainDockerInstall(status: Int32, output: String) -> String {
        let last = output.split(whereSeparator: \.isNewline).last.map(String.init) ?? ""
        switch status {
        case 3: return "This system is not supported for an automatic install: " + last
        case 4: return "Docker's signing key did not have the expected fingerprint, so nothing was installed. Try again later, and tell us if it keeps happening"
        default:
            let lines = output.split(whereSeparator: \.isNewline).suffix(3).joined(separator: " ")
            return "Installing Docker failed: " + (lines.isEmpty ? "exit \(status)" : lines)
        }
    }

    /// What uninstalling deletes, on the server and on this Mac, shown before it happens.
    static func uninstallPreview(_ record: ServerRecord) -> [String] {
        var items = ["The wtd container and its files in \(directory)",
                     "wtd's data volume: devices, networks, tokens, backups and the encryption key. This cannot be undone"]
        if let firewall = record.firewallOpened { items.append("The \(firewall) rule for UDP \(record.plan.udpPorts)") }
        items += ["The tunnel \(record.tunnelName) on this Mac", "This Mac's access token for the server, from the Keychain"]
        return items
    }
}

/// The container as `docker compose ps` describes it.
nonisolated struct ServerContainer: Equatable {
    let state: String
    let status: String
    let image: String

    var isRunning: Bool { state == "running" }
    var isHealthy: Bool { status.contains("(healthy)") }

    static func parse(_ output: String) -> ServerContainer? {
        guard let line = output.split(whereSeparator: \.isNewline).first else { return nil }
        let parts = line.split(separator: "|", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, !parts[0].isEmpty else { return nil }
        return ServerContainer(state: parts[0], status: parts[1], image: parts[2])
    }
}

/// wtd's answers that the card reads through the tunnel.
nonisolated enum WTDStatus {
    struct Health: Decodable, Equatable {
        let status: String
        let version: String
    }

    struct Peer: Decodable, Equatable, Identifiable {
        let id: String
        let name: String
        let address: String
        let state: String
        /// Nil with a wtd that does not say yet.
        var ownerDevice: Bool?
        var suspendedByOwner: Bool?
        /// The administrator whose device this is: no other administrator touches it.
        var managedBy: String?
        enum CodingKeys: String, CodingKey {
            case id, name, address, state
            case ownerDevice = "owner_device", suspendedByOwner = "suspended_by_owner", managedBy = "managed_by"
        }
    }

    struct PeersBody: Decodable { let peers: [Peer] }

    struct Stats: Decodable, Equatable {
        let running: Bool
        let endpoint: String?
        let lastHandshake: Date?
        let rxBytes: UInt64
        let txBytes: UInt64
        enum CodingKeys: String, CodingKey {
            case running, endpoint, lastHandshake = "last_handshake", rxBytes = "rx_bytes", txBytes = "tx_bytes"
        }
    }

    /// WireGuard renews the handshake every two minutes while traffic flows: older means gone.
    static let onlineWindow: TimeInterval = 180

    static func isOnline(_ stats: Stats?, now: Date = Date()) -> Bool {
        guard let last = stats?.lastHandshake else { return false }
        return now.timeIntervalSince(last) < onlineWindow
    }

    /// Go writes RFC 3339 times, with nanoseconds when it has them.
    static func decoder() -> JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let text = try decoder.singleValueContainer().decode(String.self)
            if let date = parseDate(text) { return date }
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "not a date: \(text)"))
        }
        return d
    }

    static func parseDate(_ text: String) -> Date? {
        let withFraction = ISO8601DateFormatter()
        withFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        // ISO8601DateFormatter reads milliseconds at most: trim Go's nanoseconds.
        var trimmed = text
        if let dot = text.firstIndex(of: "."),
           let end = text[dot...].firstIndex(where: { $0 == "Z" || $0 == "+" || $0 == "-" }) {
            let digits = text[text.index(after: dot)..<end]
            trimmed = String(text[..<dot]) + "." + String(digits.prefix(3)) + String(text[end...])
        }
        return withFraction.date(from: trimmed) ?? ISO8601DateFormatter().date(from: text)
    }
}

/// One line of wtd's log (JSON from slog), made readable; other lines are kept as they are.
nonisolated struct ServerLogLine: Equatable, Identifiable {
    let id: Int
    let time: Date?
    let level: String
    let message: String
    let details: String

    var isProblem: Bool { level == "WARN" || level == "ERROR" }

    static func parse(_ output: String) -> [ServerLogLine] {
        output.split(whereSeparator: \.isNewline).enumerated().map { index, raw in
            let line = String(raw)
            guard let data = line.data(using: .utf8),
                  let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let message = object["msg"] as? String else {
                return ServerLogLine(id: index, time: nil, level: "", message: line, details: "")
            }
            let rest = object.filter { !["time", "level", "msg"].contains($0.key) }
                .sorted { $0.key < $1.key }
                .map { "\($0.key)=\($0.value)" }
                .joined(separator: " ")
            return ServerLogLine(id: index, time: (object["time"] as? String).flatMap(WTDStatus.parseDate),
                                 level: object["level"] as? String ?? "", message: message, details: rest)
        }
    }
}

// MARK: - Adding a server that is already installed

/// A network as wtd lists it, with what a second Mac needs to join it.
nonisolated struct WTDNetworkDetail: Decodable, Equatable, Identifiable {
    struct Access: Decodable, Equatable {
        let internet: Bool
        let lan: Bool
        let lanPrefixes: [String]?
        let peerToPeer: Bool
        enum CodingKeys: String, CodingKey { case internet, lan, lanPrefixes = "lan_prefixes", peerToPeer = "peer_to_peer" }
    }

    let id: String
    let name: String
    let subnet: String
    let serverAddress: String
    let serverPublicKey: String
    let listenPort: Int
    let endpointHost: String
    let dns: [String]?
    let access: Access
    let state: String?

    enum CodingKeys: String, CodingKey {
        case id, name, subnet, dns, access, state
        case serverAddress = "server_address", serverPublicKey = "server_public_key"
        case listenPort = "listen_port", endpointHost = "endpoint_host"
    }

    var network: WTDNetwork {
        WTDNetwork(id: id, name: name, subnet: subnet, serverAddress: serverAddress, serverPublicKey: serverPublicKey)
    }

    /// The plan this network was set up with, as this Mac shows and saves it.
    func plan(deviceName: String) -> ServerPlan {
        var plan = ServerPlan()
        plan.networkName = name
        plan.subnet = subnet
        plan.listenPort = listenPort
        plan.endpointHost = endpointHost
        plan.dns = dns ?? []
        plan.access = ServerAccess(internet: access.internet, homeNetwork: access.lan,
                                   homePrefixes: access.lanPrefixes ?? [], peerToPeer: access.peerToPeer)
        plan.deviceName = deviceName
        return plan
    }
}

nonisolated extension WTDResponse {
    struct NetworksBody: Decodable { let networks: [WTDNetworkDetail] }

    /// The port wtd has for the network, when it is not the one this Mac saved.
    static func movedPort(networks output: String, id: String, saved: Int) -> Int? {
        let networks = try? decode(NetworksBody.self, output).networks
        guard let port = networks?.first(where: { $0.id == id })?.listenPort, port != saved else { return nil }
        return port
    }
    struct NetworkDetailBody: Decodable { let network: WTDNetworkDetail }
}

nonisolated extension ServerSetup {
    /// The image the installation runs now, from its .env (root-only).
    static let currentImageCommand = RemoteCommand(summary: "Read the installed image",
        script: "sed -n 's/^WTD_IMAGE=//p' \(quote(directory))/.env | tail -1", helper: ["image"])
}

// MARK: - WireGuard port

nonisolated extension ServerSetup {
    /// Why `port` cannot become the network's UDP port, or nil. The container publishes `port`
    /// and the nine after it, so the other networks' ports must stay inside that range.
    static func portProblem(_ port: Int, current: Int, others: [Int]) -> String? {
        if !(1024...65526).contains(port) { return "The UDP port must be between 1024 and 65526" }
        if port == current { return "The network already uses UDP \(port)" }
        if others.contains(port) { return "UDP \(port) is used by another network on this server" }
        if let outside = others.first(where: { !(port...(port + 9)).contains($0) }) {
            return "Another network on this server uses UDP \(outside), outside \(port)-\(port + 9): choose a port that keeps it in the range"
        }
        return nil
    }

    /// Moves the ports the container publishes to `newPort`-`newPort + 9`: the new range is opened
    /// in the firewall the setup opened, the container is recreated with it (the store is in the
    /// volume, so nothing else changes), then the old range is closed.
    static func portChangeCommands(image: String, from oldPort: Int, to newPort: Int, firewall: String?) -> [RemoteCommand] {
        let dir = quote(directory)
        let range = "\(newPort)-\(newPort + 9)", oldRange = "\(oldPort)-\(oldPort + 9)"
        var c = [RemoteCommand(summary: "Write .env", script: "umask 077; cat > \(dir)/.env",
                               stdin: "COMPOSE_PROJECT_NAME=wiretunnels\nWTD_IMAGE=\(image)\nWTD_UDP_PORTS=\(range)\n",
                               helper: ["write-env", image, String(newPort)])]
        switch firewall {
        case "firewalld":
            c.append(RemoteCommand(summary: "Open UDP \(range) in firewalld",
                                   script: "firewall-cmd --permanent --add-port=\(range)/udp && firewall-cmd --reload",
                                   helper: ["firewall-open", String(newPort)]))
        case "ufw":
            c.append(RemoteCommand(summary: "Open UDP \(range) in ufw", script: "ufw allow \(newPort):\(newPort + 9)/udp",
                                   helper: ["firewall-open", String(newPort)]))
        default: break
        }
        c.append(RemoteCommand(summary: "Start wtd on UDP \(range)", script: "cd \(dir) && docker compose up -d", helper: ["up"]))
        switch firewall {
        case "firewalld":
            c.append(RemoteCommand(summary: "Close UDP \(oldRange) in firewalld",
                                   script: "firewall-cmd --permanent --remove-port=\(oldRange)/udp; firewall-cmd --reload",
                                   helper: ["firewall-close", String(oldPort)]))
        case "ufw":
            c.append(RemoteCommand(summary: "Close UDP \(oldRange) in ufw", script: "ufw delete allow \(oldPort):\(oldPort + 9)/udp || true",
                                   helper: ["firewall-close", String(oldPort)]))
        default: break
        }
        return c
    }
}

nonisolated extension ClientConfigUpdate {
    /// This Mac's wg-quick file with the Endpoint moved to `port`; its host and every other line
    /// stay as they are.
    static func withPort(_ port: Int, in text: String) -> String {
        var section = ""
        return text.components(separatedBy: "\n").map { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") {
                section = line.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                return raw
            }
            let parts = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard section == "peer", parts.count == 2, parts[0].lowercased() == "endpoint",
                  let colon = parts[1].lastIndex(of: ":") else { return raw }
            return "Endpoint = \(parts[1][..<colon]):\(port)"
        }.joined(separator: "\n")
    }
}

// MARK: - Monitoring

nonisolated extension ServerSetup {
    /// The machine's state, read without root: system, kernel, uptime, CPU over one second, load,
    /// memory and the root disk. Prints key=value lines.
    static let hostStatsScript = #"""
    [ -r /etc/os-release ] && . /etc/os-release && echo "os=${PRETTY_NAME:-$ID}"
    echo "kernel=$(uname -r)"
    echo "uptime=$(cut -d' ' -f1 /proc/uptime)"
    echo "load=$(cut -d' ' -f1-3 /proc/loadavg)"
    echo "cpus=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo)"
    awk '/^MemTotal:/ { print "mem_total=" $2 } /^MemAvailable:/ { print "mem_available=" $2 }' /proc/meminfo
    df -Pk / | awk 'NR == 2 { print "disk_total=" $2; print "disk_used=" $3 }'
    read -r _ u n s i w x y z _ < /proc/stat; t1=$((u+n+s+i+w+x+y+z)); i1=$((i+w))
    sleep 1
    read -r _ u n s i w x y z _ < /proc/stat; t2=$((u+n+s+i+w+x+y+z)); i2=$((i+w))
    [ $((t2 - t1)) -gt 0 ] && echo "cpu_busy=$(( 100 * ((t2 - t1) - (i2 - i1)) / (t2 - t1) ))"
    echo "end=ok"
    """#

    static let containerStatsCommand = RemoteCommand(summary: "Read wtd's resource use",
        script: "cd \(quote(directory)) && printf 'stats=' && docker stats --no-stream --format '{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}' wtd"
            + " && printf 'started=' && docker inspect -f '{{.State.StartedAt}}|{{.RestartCount}}' wtd",
        helper: ["stats"])
}

/// The machine wtd runs on, as hostStatsScript reads it.
nonisolated struct HostStats: Equatable {
    var os = ""
    var kernel = ""
    var uptime: TimeInterval = 0
    var load: [Double] = []
    var cpus = 0
    var cpuBusy: Int?
    var memTotalKB: Int64 = 0
    var memAvailableKB: Int64 = 0
    var diskTotalKB: Int64 = 0
    var diskUsedKB: Int64 = 0

    var memUsedPercent: Int? { memTotalKB > 0 ? Int(100 * (memTotalKB - memAvailableKB) / memTotalKB) : nil }
    var diskUsedPercent: Int? { diskTotalKB > 0 ? Int(100 * diskUsedKB / diskTotalKB) : nil }

    static func parse(_ output: String) -> HostStats? {
        var h = HostStats()
        var complete = false
        for line in output.split(whereSeparator: \.isNewline) {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq]), value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            switch key {
            case "os": h.os = value
            case "kernel": h.kernel = value
            case "uptime": h.uptime = Double(value) ?? 0
            case "load": h.load = value.split(separator: " ").compactMap { Double($0) }
            case "cpus": h.cpus = Int(value) ?? 0
            case "cpu_busy": h.cpuBusy = Int(value)
            case "mem_total": h.memTotalKB = Int64(value) ?? 0
            case "mem_available": h.memAvailableKB = Int64(value) ?? 0
            case "disk_total": h.diskTotalKB = Int64(value) ?? 0
            case "disk_used": h.diskUsedKB = Int64(value) ?? 0
            case "end": complete = value == "ok"
            default: break
            }
        }
        return complete ? h : nil
    }
}

/// wtd's container as `docker stats` and `docker inspect` describe it.
nonisolated struct ContainerStats: Equatable {
    var cpuPercent: Double?
    var memory = ""        // "12.5MiB / 3.8GiB"
    var memPercent: Double?
    var network = ""       // "1.2MB / 3.4MB" (received / sent)
    var startedAt: Date?
    var restarts = 0

    static func parse(_ output: String) -> ContainerStats? {
        var c = ContainerStats()
        var found = false
        for line in output.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("stats=") {
                let parts = line.dropFirst("stats=".count).split(separator: "|", omittingEmptySubsequences: false).map(String.init)
                guard parts.count == 4 else { continue }
                c.cpuPercent = Double(parts[0].replacingOccurrences(of: "%", with: ""))
                c.memory = parts[1]
                c.memPercent = Double(parts[2].replacingOccurrences(of: "%", with: ""))
                c.network = parts[3]
                found = true
            } else if line.hasPrefix("started=") {
                let parts = line.dropFirst("started=".count).split(separator: "|").map(String.init)
                c.startedAt = parts.first.flatMap(WTDStatus.parseDate)
                c.restarts = parts.count > 1 ? Int(parts[1]) ?? 0 : 0
            }
        }
        return found ? c : nil
    }
}

/// "3 d 4 h", "2 h 5 min", "40 min": how long something has been up.
nonisolated func uptimeText(_ seconds: TimeInterval) -> String {
    let s = Int(max(0, seconds))
    let d = s / 86_400, h = (s % 86_400) / 3_600, m = (s % 3_600) / 60
    if d > 0 { return "\(d) d \(h) h" }
    if h > 0 { return "\(h) h \(m) min" }
    return "\(m) min"
}

// MARK: - Diagnosis

/// One step of the Server card's diagnosis, in the order a connection needs them.
nonisolated struct DiagnosisStep: Identifiable, Equatable {
    enum Result: Equatable { case waiting, running, ok(String), warn(String), fail(String), skipped(String) }
    /// `usePort`: wtd moved to another port and this Mac was not told.
    enum Fix: Equatable { case connectTunnel, restartWTD, usePort(Int) }
    let id: String
    let title: String
    var result: Result = .waiting
    var fix: Fix?

    static let all: [DiagnosisStep] = [
        DiagnosisStep(id: "ssh", title: "SSH reaches the server"),
        DiagnosisStep(id: "container", title: "wtd's container runs and is healthy"),
        DiagnosisStep(id: "port", title: "wtd listens on its UDP port"),
        DiagnosisStep(id: "route", title: "This Mac's way to the server"),
        DiagnosisStep(id: "tunnel", title: "The tunnel on this Mac is on"),
        DiagnosisStep(id: "api", title: "wtd answers through the tunnel"),
        DiagnosisStep(id: "handshake", title: "This Mac's handshake is recent"),
    ]
}

// MARK: - Activity

/// One event of wtd's audit log, as /v1/audit returns it.
nonisolated struct WTDAuditEvent: Decodable, Equatable, Identifiable {
    let id: Int64
    let at: Date
    let actor: String
    let action: String
    let peerID: String?
    let outcome: String
    enum CodingKeys: String, CodingKey { case id, at, actor, action, outcome, peerID = "peer_id" }

    /// "peer.revoke" -> "Device revoked", in words people read.
    var summary: String {
        let known: [String: String] = [
            "network.create": "Network created", "network.access": "Network access changed",
            "peer.create": "Device added", "peer.suspend": "Device suspended", "peer.resume": "Device resumed",
            "peer.revoke": "Device revoked", "peer.update": "Device changed",
            "token.create": "Access token created", "token.revoke": "Access token revoked",
            "access_request.create": "Access requested", "access_request.confirm": "Access request confirmed",
            "access_request.reject": "Access request rejected", "peer.access": "Device access changed",
        ]
        return known[action] ?? action
    }

    /// "token t-1 (WireTunnels on MacPro) via peer p-2" -> "WireTunnels on MacPro"; the local socket stays as it is.
    var who: String {
        if let open = actor.firstIndex(of: "("), let close = actor[open...].firstIndex(of: ")") {
            return String(actor[actor.index(after: open)..<close])
        }
        return actor
    }

    var failed: Bool { outcome != "ok" && outcome != "success" && !outcome.isEmpty }
}

nonisolated struct WTDAuditBody: Decodable { let events: [WTDAuditEvent] }

// MARK: - Changing what devices reach

nonisolated enum ClientConfigUpdate {
    /// Internet and the home network change what a device sends into the tunnel (AllowedIPs);
    /// devices seeing each other does not.
    static func needsNewConfigs(old: ServerAccess, new: ServerAccess) -> Bool {
        old.internet != new.internet || old.homeNetwork != new.homeNetwork || (new.homeNetwork && old.homePrefixes != new.homePrefixes)
    }

    /// This Mac's wg-quick file with wtd's new AllowedIPs and DNS; the private key, the address,
    /// the Endpoint (this Mac keeps the address it reaches the server with) and every other line
    /// stay as they are.
    static func apply(_ config: WTDClientConfig, to text: String) -> String {
        var out: [String] = []
        var section = ""
        var wroteDNS = false
        for raw in text.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") {
                if section == "interface", !wroteDNS, !config.dns.isEmpty { insertBeforeBlank(&out, "DNS = \(config.dns.joined(separator: ", "))") }
                section = line.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                out.append(raw)
                continue
            }
            let key = line.split(separator: "=", maxSplits: 1).first.map { $0.trimmingCharacters(in: .whitespaces).lowercased() } ?? ""
            switch (section, key) {
            case ("interface", "dns"):
                wroteDNS = true
                if !config.dns.isEmpty { out.append("DNS = \(config.dns.joined(separator: ", "))") }
            case ("peer", "allowedips"): out.append("AllowedIPs = \(config.allowedIPs.joined(separator: ", "))")
            default: out.append(raw)
            }
        }
        return out.joined(separator: "\n")
    }

    private static func insertBeforeBlank(_ lines: inout [String], _ line: String) {
        var i = lines.count
        while i > 0, lines[i - 1].trimmingCharacters(in: .whitespaces).isEmpty { i -= 1 }
        lines.insert(line, at: i)
    }
}

/// What this Mac's access may do to a device, as wtd enforces it: removing is the owner's (a
/// person may remove its own), and so are the owner's devices and the suspensions it decided.
/// Another administrator's devices are that administrator's.
nonisolated struct DeviceRights: Equatable {
    let suspendOrResume: Bool
    /// Revoke, and Replace, which revokes the old configuration.
    let revoke: Bool

    var any: Bool { suspendOrResume || revoke }

    /// `mine`: this Mac's own device, which is how wtd names an invited administrator.
    init(_ peer: WTDStatus.Peer, owner: Bool, member: Bool, mine: String) {
        let heldByOwner = peer.state == "suspended" && peer.suspendedByOwner == true
        let anothers = !(peer.managedBy ?? "").isEmpty && peer.managedBy != mine
        suspendOrResume = owner || (peer.ownerDevice != true && !heldByOwner && !anothers)
        // Revoking and adding again would lift an owner's suspension.
        revoke = owner || (member && !heldByOwner)
    }
}

nonisolated struct WTDPeerConfigBody: Decodable {
    let clientConfig: WTDClientConfig
    enum CodingKeys: String, CodingKey { case clientConfig = "client_config" }
}

// MARK: - Update check

/// A wtd version as the release pipeline tags it: X.Y.Z, or X.Y.Z-label for test builds.
nonisolated struct WTDVersion: Comparable, Equatable, CustomStringConvertible {
    let major: Int, minor: Int, patch: Int
    let prerelease: String?

    init?(_ text: String) {
        let parts = text.split(separator: "-", maxSplits: 1).map(String.init)
        let nums = parts[0].split(separator: ".").compactMap { Int($0) }
        guard nums.count == 3, parts[0].split(separator: ".").count == 3 else { return nil }
        (major, minor, patch) = (nums[0], nums[1], nums[2])
        prerelease = parts.count > 1 ? parts[1] : nil
    }

    var description: String { "\(major).\(minor).\(patch)" + (prerelease.map { "-\($0)" } ?? "") }
    var isTest: Bool { prerelease != nil }

    /// Semantic version order; a release follows its own test builds; labels compare by their
    /// trailing number (test2 < test10), then as text.
    static func < (a: WTDVersion, b: WTDVersion) -> Bool {
        if (a.major, a.minor, a.patch) != (b.major, b.minor, b.patch) { return (a.major, a.minor, a.patch) < (b.major, b.minor, b.patch) }
        switch (a.prerelease, b.prerelease) {
        case (nil, nil), (nil, _?): return false
        case (_?, nil): return true
        case let (x?, y?):
            let (px, nx) = split(x), (py, ny) = split(y)
            if px == py, let nx, let ny { return nx < ny }
            return x < y
        }
    }

    /// "test12" -> ("test", 12); "rc" -> ("rc", nil).
    private static func split(_ label: String) -> (String, Int?) {
        let digits = String(label.reversed().prefix(while: \.isNumber).reversed())
        return (String(label.dropLast(digits.count)), Int(digits))
    }
}

nonisolated enum WTDUpdate {
    /// The newest wtd this version of WireTunnels can manage: same major, minor up to this.
    static let supportedMajor = 0
    static let supportedMinor = 1

    static func isSupported(_ v: WTDVersion) -> Bool { v.major == supportedMajor && v.minor <= supportedMinor }

    /// The newest version among the registry's tags. Test builds count only for a server that
    /// already runs one (the wtd-dev channel); a release server never moves to a test build.
    static func latest(tags: [String], current: WTDVersion?) -> WTDVersion? {
        let wantsTests = current?.isTest ?? false
        return tags.compactMap(WTDVersion.init).filter { wantsTests || !$0.isTest }.max()
    }

    /// "ghcr.io/fmdigitech/wtd-dev@sha256:…" or "…:0.1.0" -> "fmdigitech/wtd-dev" on ghcr.io.
    static func repository(of image: String) -> String? {
        guard image.hasPrefix("ghcr.io/") else { return nil }
        var rest = String(image.dropFirst("ghcr.io/".count))
        if let at = rest.firstIndex(of: "@") { rest = String(rest[..<at]) }
        if let colon = rest.lastIndex(of: ":"), !rest[colon...].contains("/") { rest = String(rest[..<colon]) }
        return rest.isEmpty ? nil : rest
    }

    struct TagList: Decodable { let tags: [String]? }
    struct RegistryToken: Decodable { let token: String }

    /// What the update check found, and whether the update can run now.
    struct Status: Equatable {
        enum Check: Equatable { case ok(String), warn(String), fail(String) }
        var current: WTDVersion?
        var latest: WTDVersion?
        /// The image to update to, pinned by digest.
        var image: String?
        var checks: [Check] = []
        var available: Bool { if let latest, let current { return current < latest } else { return false } }
        var blocked: Bool { checks.contains { if case .fail = $0 { return true } else { return false } } }
    }

    /// Run on the server without root: free space where Docker keeps images, and whether the
    /// registry answers from there.
    static let preflightScript = #"""
    d=/var/lib/docker; [ -d "$d" ] || d=/
    echo "free_kb=$(df -Pk "$d" 2>/dev/null | awk 'NR == 2 { print $4 }')"
    if command -v curl >/dev/null 2>&1; then echo "registry=$(curl -s -o /dev/null -m 10 -w '%{http_code}' https://ghcr.io/v2/ 2>/dev/null)"
    elif command -v wget >/dev/null 2>&1; then wget -q -T 10 -O /dev/null https://ghcr.io/v2/ 2>/dev/null; echo "registry=$?"
    else echo "registry=unknown"; fi
    echo "end=ok"
    """#

    /// 401 from ghcr.io/v2/ means it answered (it wants a token).
    static func preflightChecks(_ output: String) -> [Status.Check] {
        var values: [String: String] = [:]
        for line in output.split(whereSeparator: \.isNewline) {
            if let eq = line.firstIndex(of: "=") { values[String(line[..<eq])] = String(line[line.index(after: eq)...]) }
        }
        var checks: [Status.Check] = []
        if let kb = Int64(values["free_kb"] ?? "") {
            let free = ByteCountFormatter.string(fromByteCount: kb * 1024, countStyle: .file)
            checks.append(kb >= 500_000 ? .ok("\(free) free for the new image")
                          : .fail("Only \(free) free on the server: the new image and the backup need at least 500 MB"))
        } else {
            checks.append(.warn("Could not read the free space on the server"))
        }
        switch values["registry"] {
        case "401", "200", "0": checks.append(.ok("The server reaches the image registry"))
        case "unknown", nil: checks.append(.warn("Could not test whether the server reaches the image registry"))
        default: checks.append(.fail("The server does not reach ghcr.io: the update would stop at the download. Check its internet connection and DNS"))
        }
        return checks
    }
}

nonisolated extension ClientConfigUpdate {
    /// A device's configuration with another address for the server (the port stays).
    static func withEndpointHost(_ text: String, host: String) -> String {
        text.components(separatedBy: "\n").map { line in
            let t = line.trimmingCharacters(in: .whitespaces)
            guard t.lowercased().hasPrefix("endpoint"), let eq = t.firstIndex(of: "=") else { return line }
            let value = t[t.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            let port = value.split(separator: ":").last.map(String.init) ?? "51820"
            return "Endpoint = \(host):\(port)"
        }.joined(separator: "\n")
    }
}

nonisolated extension ServerSetup {
    /// Asks two public services, from the server, which address the Internet sees it with.
    /// Prints one IPv4 address or nothing. Run without root.
    static let publicAddressScript =
        "for u in https://api.ipify.org https://ifconfig.me/ip; do "
        + "a=$( (curl -s -4 -m 8 \"$u\" || wget -q -T 8 -O - \"$u\") 2>/dev/null | tr -d ' \\r\\n'); "
        + "case \"$a\" in *[!0-9.]*|'') ;; *) echo \"$a\"; exit 0;; esac; done"

    static func publicAddress(from output: String) -> String? {
        let a = output.trimmingCharacters(in: .whitespacesAndNewlines)
        guard IPv4Prefix(a + "/32") != nil, !isPrivateHost(a) else { return nil }
        return a
    }
}
