import Darwin
import Foundation

/// A host named in the user's SSH configuration.
nonisolated struct SSHHost: Identifiable, Equatable, Hashable, Sendable {
    let alias: String
    let hostName: String
    let user: String?
    let port: Int
    /// Set when it is reached through another host, so it cannot be checked directly.
    let jump: String?
    var id: String { alias }
}

nonisolated enum SSHConfigParser {
    private struct Block {
        let patterns: [String]
        var options: [String: String] = [:]
    }

    /// The concrete `Host` aliases of a configuration, with the options ssh would give them:
    /// for each option, the first block that matches and sets it wins. `Match` blocks are ignored.
    /// `include` returns the contents of the files an `Include` line names.
    static func hosts(_ text: String, include: (String) -> [String]) -> [SSHHost] {
        var blocks = [Block(patterns: ["*"])]
        var ignoring = false
        func read(_ text: String, depth: Int) {
            for line in text.split(whereSeparator: \.isNewline) {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                guard !trimmed.hasPrefix("#"),
                      let end = trimmed.firstIndex(where: { $0 == " " || $0 == "\t" || $0 == "=" }) else { continue }
                let key = trimmed[..<end].lowercased()
                let value = trimmed[end...].trimmingCharacters(in: CharacterSet(charactersIn: " \t="))
                    .replacingOccurrences(of: "\"", with: "")
                guard !value.isEmpty else { continue }
                switch key {
                case "host":
                    ignoring = false
                    blocks.append(Block(patterns: value.split(whereSeparator: \.isWhitespace).map(String.init)))
                case "match":
                    ignoring = true
                case "include" where !ignoring && depth < 8:
                    let enclosing = blocks[blocks.count - 1].patterns
                    let count = blocks.count
                    for pattern in value.split(whereSeparator: \.isWhitespace) {
                        include(String(pattern)).forEach { read($0, depth: depth + 1) }
                    }
                    // What follows belongs to the block the Include is in, not to the last included one.
                    if blocks.count != count || ignoring {
                        blocks.append(Block(patterns: enclosing))
                        ignoring = false
                    }
                default:
                    if !ignoring, blocks[blocks.count - 1].options[key] == nil { blocks[blocks.count - 1].options[key] = value }
                }
            }
        }
        read(text, depth: 0)

        func matches(_ alias: String, _ patterns: [String]) -> Bool {
            var found = false
            for pattern in patterns {
                let negated = pattern.hasPrefix("!")
                if fnmatch(negated ? String(pattern.dropFirst()) : pattern, alias, 0) == 0 {
                    if negated { return false }
                    found = true
                }
            }
            return found
        }
        var seen = Set<String>()
        let aliases = blocks.flatMap(\.patterns).filter { pattern in
            !pattern.contains(where: { "*?!".contains($0) }) && !pattern.hasPrefix("-") && seen.insert(pattern).inserted
        }
        return aliases.map { alias in
            let applying = blocks.filter { matches(alias, $0.patterns) }
            func option(_ key: String) -> String? { applying.lazy.compactMap { $0.options[key] }.first }
            let jump = [option("proxyjump"), option("proxycommand")].compactMap { $0 }.first { $0.lowercased() != "none" }
            return SSHHost(alias: alias, hostName: option("hostname")?.replacingOccurrences(of: "%h", with: alias) ?? alias,
                           user: option("user"), port: option("port").flatMap(Int.init) ?? 22, jump: jump)
        }
    }
}

/// A machine this Mac has recently talked to on the local network.
nonisolated struct LANDevice: Identifiable, Equatable, Hashable, Sendable {
    let ip: String
    let mac: String
    let name: String?
    let interface: String
    var id: String { "\(interface) \(ip)" }
}

nonisolated enum ARPParser {
    /// Reads `arp -a`: "name (ip) at mac on en0 …". Broadcast, multicast and unanswered entries
    /// are not machines.
    static func devices(_ output: String) -> [LANDevice] {
        var seen = Set<String>()
        let devices = output.split(separator: "\n").compactMap { line -> LANDevice? in
            let words = line.split(separator: " ").map(String.init)
            guard words.count >= 6, words[1].hasPrefix("("), words[2] == "at", words[4] == "on" else { return nil }
            let bytes = words[3].split(separator: ":").compactMap { UInt8($0, radix: 16) }
            // The low bit of the first byte marks group addresses.
            guard bytes.count == 6, bytes[0] & 1 == 0 else { return nil }
            let device = LANDevice(ip: words[1].trimmingCharacters(in: CharacterSet(charactersIn: "()")),
                                   mac: bytes.map { String(format: "%02x", $0) }.joined(separator: ":"),
                                   name: words[0] == "?" ? nil : words[0], interface: words[5])
            return seen.insert(device.id).inserted ? device : nil
        }
        return devices.sorted { $0.ip.compare($1.ip, options: .numeric) == .orderedAscending }
    }

    /// The other addresses of the /24 around a private IPv4 address; nothing for a public one.
    // shortcut: larger subnets are only swept in the /24 this Mac is in.
    static func sweep(around address: String) -> [String] {
        let parts = address.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4 else { return [] }
        let isPrivate = parts[0] == 10 || (parts[0] == 172 && (16...31).contains(parts[1])) || (parts[0] == 192 && parts[1] == 168)
        guard isPrivate else { return [] }
        return (1...254).compactMap { last in
            last == Int(parts[3]) ? nil : "\(parts[0]).\(parts[1]).\(parts[2]).\(last)"
        }
    }
}
