import Combine
import Darwin
import Foundation

/// The network side of "My Machines". Everything is unprivileged and runs when the user asks.
nonisolated enum MachinesNetwork {
    enum Reach: Equatable, Sendable {
        case answers
        /// The machine is there but nothing listens on that port.
        case refuses
        case noAnswer
    }

    /// The user's SSH configuration, following `Include` the way ssh does (relative to ~/.ssh).
    static func sshHosts(home: String = NSHomeDirectory()) -> [SSHHost] {
        let folder = home + "/.ssh"
        guard let config = read(folder + "/config") else { return [] }
        return SSHConfigParser.hosts(config) { pattern in
            let expanded = pattern.hasPrefix("~/") ? home + pattern.dropFirst()
                : pattern.hasPrefix("/") ? pattern : "\(folder)/\(pattern)"
            return files(matching: expanded).compactMap(read)
        }
    }

    private static func read(_ path: String) -> String? {
        var isFolder: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isFolder), !isFolder.boolValue,
              let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int,
              size < 1_000_000 else { return nil }
        return try? String(contentsOfFile: path, encoding: .utf8)
    }

    private static func files(matching pattern: String) -> [String] {
        var result = glob_t()
        defer { globfree(&result) }
        guard glob(pattern, 0, nil, &result) == 0 else { return [] }
        return (0..<Int(result.gl_matchc)).compactMap { result.gl_pathv[$0].map { String(cString: $0) } }
    }

    /// Opens a TCP connection and closes it again. Also returns the IPv4 address used, to match
    /// the machine with the local network. Blocking.
    static func reach(host: String, port: Int, timeout: Int32 = 3000) -> (Reach, String?) {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &list) == 0, let list else { return (.noAnswer, nil) }
        defer { freeaddrinfo(list) }
        var entry: UnsafeMutablePointer<addrinfo>? = list
        var ipv4: String?
        while let current = entry {
            defer { entry = current.pointee.ai_next }
            if current.pointee.ai_family == AF_INET, ipv4 == nil {
                var name = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(current.pointee.ai_addr, current.pointee.ai_addrlen, &name, socklen_t(name.count),
                               nil, 0, NI_NUMERICHOST) == 0 { ipv4 = String(cString: name) }
            }
            let descriptor = socket(current.pointee.ai_family, SOCK_STREAM, 0)
            guard descriptor >= 0 else { continue }
            defer { close(descriptor) }
            _ = fcntl(descriptor, F_SETFL, O_NONBLOCK)
            if connect(descriptor, current.pointee.ai_addr, current.pointee.ai_addrlen) == 0 { return (.answers, ipv4) }
            if errno == ECONNREFUSED { return (.refuses, ipv4) }
            guard errno == EINPROGRESS else { continue }
            var waiting = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
            guard poll(&waiting, 1, timeout) > 0 else { continue }
            var failure: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &failure, &length)
            if failure == 0 { return (.answers, ipv4) }
            if failure == ECONNREFUSED { return (.refuses, ipv4) }
        }
        return (.noAnswer, ipv4)
    }

    /// One empty UDP datagram to the discard port of each address, which makes macOS ask for its
    /// hardware address. The answers then appear in the ARP table.
    static func poke(_ addresses: [String]) {
        let descriptor = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard descriptor >= 0 else { return }
        defer { close(descriptor) }
        for text in addresses {
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = UInt16(9).bigEndian
            guard inet_pton(AF_INET, text, &address.sin_addr) == 1 else { continue }
            _ = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(descriptor, nil, 0, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    /// Names are looked up first; if that takes too long, addresses alone.
    static func arpTable() -> [LANDevice] {
        for arguments in [["-a"], ["-an"]] {
            if let result = MeshVPNRunner.run("/usr/sbin/arp", arguments, timeout: 12), result.exitStatus == 0 {
                return ARPParser.devices(String(decoding: result.output, as: UTF8.self))
            }
        }
        return []
    }
}

@MainActor
final class MachinesManager: ObservableObject {
    enum Status: Equatable {
        case checking
        case checked(MachinesNetwork.Reach)
        case throughJump
    }

    private static let macKey = "machines.macByAlias"

    @Published private(set) var hosts: [SSHHost] = []
    @Published private(set) var status: [String: Status] = [:]
    @Published private(set) var devices: [LANDevice] = []
    /// Hardware addresses learned while a host was on the local network, to wake it later.
    @Published private(set) var macs: [String: String] = [:]
    @Published private(set) var isChecking = false
    @Published private(set) var isScanning = false
    @Published private(set) var message: String?

    private var addresses: [String: String] = [:]
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        macs = defaults.dictionary(forKey: Self.macKey) as? [String: String] ?? [:]
    }

    /// Reads local files and the ARP table only.
    func load() async {
        hosts = await Task.detached { MachinesNetwork.sshHosts() }.value
        devices = await Task.detached { MachinesNetwork.arpTable() }.value
        learnHardwareAddresses()
    }

    /// Connects once to the SSH port of every host that can be reached directly.
    func checkHosts() async {
        guard !isChecking else { return }
        isChecking = true
        defer { isChecking = false }
        for host in hosts { status[host.alias] = host.jump == nil ? .checking : .throughJump }
        await withTaskGroup(of: (String, MachinesNetwork.Reach, String?).self) { group in
            for host in hosts where host.jump == nil {
                group.addTask {
                    let (reach, address) = await Task.detached {
                        MachinesNetwork.reach(host: host.hostName, port: host.port)
                    }.value
                    return (host.alias, reach, address)
                }
            }
            for await (alias, reach, address) in group {
                status[alias] = .checked(reach)
                if let address { addresses[alias] = address }
            }
        }
        devices = await Task.detached { MachinesNetwork.arpTable() }.value
        learnHardwareAddresses()
    }

    /// Asks every address of the local /24 to show itself.
    func scan() async {
        guard !isScanning else { return }
        isScanning = true
        defer { isScanning = false }
        message = nil
        let mine = PhysicalNetworkSnapshot.readSystem()?.ipv4AddressesByInterface.values.flatMap { $0 } ?? []
        let targets = mine.flatMap(ARPParser.sweep(around:))
        guard !targets.isEmpty else {
            message = "This Mac is not on a private IPv4 network, so nothing was scanned."
            return
        }
        await Task.detached { MachinesNetwork.poke(targets) }.value
        try? await Task.sleep(for: .seconds(2))
        devices = await Task.detached { MachinesNetwork.arpTable() }.value
        learnHardwareAddresses()
    }

    func wake(name: String, mac: String) {
        message = MagicPacket.send(to: WakeTarget(name: name, macAddress: mac))
            ? "Wake-on-LAN packet sent to \(name). Whether it wakes depends on its settings."
            : "The Wake-on-LAN packet for \(name) could not be sent."
    }

    private func learnHardwareAddresses() {
        var updated = macs
        for (alias, address) in addresses {
            if let device = devices.first(where: { $0.ip == address }) { updated[alias] = device.mac }
        }
        // A host written as a local address is known from the table without checking it.
        for host in hosts {
            if let device = devices.first(where: { $0.ip == host.hostName }) { updated[host.alias] = device.mac }
        }
        guard updated != macs else { return }
        macs = updated
        defaults.set(updated, forKey: Self.macKey)
    }
}
