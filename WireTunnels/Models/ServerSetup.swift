import Foundation

// The "Server" assistant installs wtd (Server/ in this repository) on a Linux machine over SSH
// and connects this Mac to it, so nobody needs a terminal (ROADMAP-PIATTAFORMA.md 1.2).
// Everything here is plain Swift so the test scripts can compile it: what to install, which
// fixed commands run on the server, and how their answers are read. The process work lives in
// ServerSetupService.swift.

/// The machine wtd goes on, reached with the user's own SSH keys.
nonisolated struct ServerTarget: Codable, Equatable, Hashable {
    var host: String
    var port = 22
    var user: String
    /// wtd runs on this Mac, in Docker Desktop: the same commands, run here without SSH or sudo.
    var local: Bool?

    var isLocal: Bool { local == true }
    /// How the server is called on screen.
    var label: String { isLocal ? "this Mac" : host }

    static var thisMac: ServerTarget { ServerTarget(host: "127.0.0.1", user: NSUserName(), local: true) }

    /// Why the target cannot be used, or nil.
    var problem: String? {
        if isLocal { return nil }
        let h = host.trimmingCharacters(in: .whitespaces)
        if h.isEmpty { return "Enter the server's address" }
        if !ServerSetup.isHost(h) { return "The address must be a host name or an IP address, without ssh:// or a port" }
        if !(1...65535).contains(port) { return "The SSH port must be between 1 and 65535" }
        if !ServerSetup.isUser(user) { return "Enter the user you log in with, such as root or ubuntu" }
        return nil
    }
}

/// What each device of the new network may reach through the server (wtd stage T4).
nonisolated struct ServerAccess: Codable, Equatable {
    var internet = false
    var homeNetwork = false
    var homePrefixes: [String] = []
    var peerToPeer = false

    /// The body of wtd's "access" object.
    var json: [String: Any] {
        ["internet": internet, "lan": homeNetwork && !homePrefixes.isEmpty, "lan_prefixes": homeNetwork ? homePrefixes : [],
         "peer_to_peer": peerToPeer]
    }
}

/// Everything the user chooses before anything is installed.
nonisolated struct ServerPlan: Codable, Equatable {
    var networkName = "Home"
    var subnet = "10.66.0.0/24"
    var listenPort = 51820
    /// The address devices use to reach the server: public to connect from anywhere, private for its network only.
    var endpointHost = ""
    var dns: [String] = []
    var access = ServerAccess()
    var deviceName = ServerSetup.suggestedName(Host.current().localizedName ?? "")

    /// The ports published by the container: the network's own and nine spare ones for more networks.
    var udpPorts: String { "\(listenPort)-\(listenPort + 9)" }

    var problem: String? {
        if !ServerSetup.isName(networkName) { return "The network name uses letters, digits, spaces and . _ - only (at most 64)" }
        if !ServerSetup.isName(deviceName) { return "The device name uses letters, digits, spaces and . _ - only (at most 64)" }
        guard let prefix = IPv4Prefix(subnet), prefix.bits >= 16, prefix.bits <= 28 else {
            return "The address range must be a private IPv4 network between /16 and /28, such as 10.66.0.0/24"
        }
        if !prefix.isPrivate { return "The address range must be private (10.x, 172.16-31.x or 192.168.x)" }
        if !(1024...65526).contains(listenPort) { return "The UDP port must be between 1024 and 65526" }
        if !ServerSetup.isHost(endpointHost) { return "Enter the address or name devices will use to reach the server" }
        for d in dns where IPv4Prefix(d + "/32") == nil { return "DNS server \(d) is not an IPv4 address" }
        for p in access.homePrefixes {
            guard let lan = IPv4Prefix(p) else { return "\(p) is not a network such as 192.168.1.0/24" }
            if lan.overlaps(prefix) { return "The home network \(p) overlaps the VPN range \(subnet)" }
        }
        if access.homeNetwork && access.homePrefixes.isEmpty { return "Add the home network to reach, such as 192.168.1.0/24" }
        return nil
    }
}

/// A minimal IPv4 CIDR, enough to validate what the user types.
nonisolated struct IPv4Prefix: Equatable {
    let address: UInt32
    let bits: Int

    init?(_ text: String) {
        let parts = text.trimmingCharacters(in: .whitespaces).split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let bits = Int(parts[1]), (0...32).contains(bits) else { return nil }
        let octets = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var value: UInt32 = 0
        for o in octets {
            guard !o.isEmpty, o.count <= 3, o.allSatisfy(\.isNumber), let n = UInt32(o), n <= 255 else { return nil }
            value = value << 8 | n
        }
        let mask: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        guard value & mask == value else { return nil } // host bits must be zero
        self.address = value
        self.bits = bits
    }

    var mask: UInt32 { bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits) }

    func overlaps(_ other: IPv4Prefix) -> Bool {
        let m = bits < other.bits ? mask : other.mask
        return address & m == other.address & m
    }

    var isPrivate: Bool {
        [IPv4Prefix("10.0.0.0/8")!, IPv4Prefix("172.16.0.0/12")!, IPv4Prefix("192.168.0.0/16")!]
            .contains { $0.bits <= bits && $0.overlaps(self) }
    }

    /// Whether the IPv4 address `host` falls inside this network.
    func contains(host: String) -> Bool {
        guard let h = IPv4Prefix(host + "/32") else { return false }
        return h.address & mask == address
    }
}

/// Pages of the WireTunnels guide on the website, linked from the info buttons.
nonisolated enum ServerGuide: String {
    case reachFromOutside = "reach-from-outside"
    case access = "what-devices-can-reach"
    case addressRange = "address-range"
    case udpPort = "udp-port"
    case connectionProblems = "connection-problems"
    case dedicatedUser = "dedicated-user"
    case recoveryKit = "recovery-kit"

    static let base = "https://fmdigitech.com/en/wiretunnels/guides"
    var url: URL { URL(string: "\(Self.base)#\(rawValue)")! }
}

/// How this Mac reaches the server's address right now (`route -n get`).
nonisolated struct EndpointRoute: Equatable {
    let address: String
    let interfaceName: String

    /// Another VPN (utun, ipsec, ppp): the server is reached through it, not through the router.
    var throughOtherVPN: Bool { ["utun", "ipsec", "ppp"].contains { interfaceName.hasPrefix($0) } }
}

nonisolated extension ServerPlan {
    /// Choices that would stop this Mac's tunnel from ever reaching the server, explained before
    /// anything is installed. Empty when nothing is known to go wrong.
    func routeWarnings(_ route: EndpointRoute?) -> [String] {
        // lo0: the server is this Mac itself, whose own tunnel carries only the VPN range.
        guard let route, route.interfaceName != "lo0" else { return [] }
        var warnings: [String] = []
        if access.internet && route.throughOtherVPN {
            warnings.append("This Mac reaches \(endpointHost) through another VPN (\(route.interfaceName)). With internet through the server, macOS sends the tunnel's own traffic to your router instead, so it never reaches the server. Turn off internet through the server, or set up from a Mac on the server's network")
        }
        if access.homeNetwork, let lan = access.homePrefixes.first(where: { IPv4Prefix($0)?.contains(host: route.address) == true }) {
            warnings.append("\(lan) contains the server's own address \(route.address), so this Mac would send the tunnel into itself and never connect. Devices that use this address are already on the server's network: turn off the home network, or use the server's public address")
        }
        return warnings
    }
}

/// How root commands run on the server.
nonisolated enum SudoMode: Equatable {
    case root
    case passwordless
    /// sudo asks for a password; the user typed it for this session only (never saved).
    case password(String)
    /// The dedicated "wiretunnels" user: only wtctl, through sudo without a password.
    case helper
}

nonisolated enum ServerSetup {
    /// Where wtd's compose project lives on the server.
    static let directory = "/opt/wiretunnels-server"
    static let containerConfig = "/etc/wtd/wtd.json"
    /// The wtd release this build of the app installs. A release pins the image by digest;
    /// the "ServerSetup.image" default overrides it for testing.
    static let defaultImage = "ghcr.io/fmdigitech/wtd:0.1.0"
    /// The oldest wtctl this build accepts. Older ones have known holes, and only an
    /// administrator can replace them, by creating the dedicated user again.
    static let wtctlVersion = 6
    static let outdatedToolsMessage = "The WireTunnels tools on the server are out of date and have a known security problem. To update them, open the Server assistant, enter this server with an administrator's login and choose “Create it for me…”"
    /// An older wtctl refuses an action it does not know: say what to do, not what it said.
    static func toolsAreOutdated(_ output: String) -> Bool { output.contains("wtctl: unknown action:") }
    /// The port of wtd's network API on the server address of each network.
    static let apiPort = 8640

    static var image: String {
        UserDefaults.standard.string(forKey: "ServerSetup.image").flatMap { isImage($0) ? $0 : nil } ?? defaultImage
    }

    // MARK: Validation (everything that reaches a remote command goes through these)

    static func isHost(_ s: String) -> Bool {
        guard !s.isEmpty, s.count <= 253 else { return false }
        if IPv4Prefix(s + "/32") != nil { return true }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        return labels.allSatisfy { label in
            guard (1...63).contains(label.count), label.first != "-", label.last != "-" else { return false }
            return label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }
    }

    static func isUser(_ s: String) -> Bool {
        guard (1...32).contains(s.count), let first = s.first, first.isASCII, first.isLetter || first == "_" else { return false }
        return s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0)) }
    }

    /// The Mac's own name as a device name: macOS writes "Anna’s MacBook" with an apostrophe that
    /// neither the app nor wtd accepts.
    static func suggestedName(_ computerName: String) -> String {
        let plain = computerName.replacingOccurrences(of: "\u{2019}", with: "'").filter { isName("a\($0)a") }
        let name = String(plain.prefix(64)).trimmingCharacters(in: .whitespaces)
        return isName(name) ? name : "This Mac"
    }

    static func isName(_ s: String) -> Bool {
        guard (1...64).contains(s.count), s.trimmingCharacters(in: .whitespaces) == s else { return false }
        return s.allSatisfy { $0.isLetter || $0.isNumber || " ._-'".contains($0) }
    }

    static func isImage(_ s: String) -> Bool {
        guard (1...255).contains(s.count) else { return false }
        return s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "./:@_-".contains($0)) }
    }

    /// Single-quotes a string for sh. Only validated values reach commands, this is the last line.
    static func quote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    // MARK: Files written on the server

    static func envFile(_ plan: ServerPlan, image: String) -> String {
        "COMPOSE_PROJECT_NAME=wiretunnels\nWTD_IMAGE=\(image)\nWTD_UDP_PORTS=\(plan.udpPorts)\n"
    }

    // MARK: Read-only look at the server (step "Checks")

    /// One sh script, read-only, that prints key=value lines. Nothing is installed or changed.
    static let probeScript = #"""
    echo "os=$(uname -s)"
    echo "arch=$(uname -m)"
    [ -r /etc/os-release ] && . /etc/os-release && echo "distro=${PRETTY_NAME:-$ID}"
    echo "uid=$(id -u)"
    if [ "$(id -u)" = 0 ]; then echo "sudo=root"
    elif command -v sudo >/dev/null 2>&1; then
      if sudo -n true 2>/dev/null; then echo "sudo=passwordless"; else echo "sudo=password"; fi
    else echo "sudo=missing"; fi
    if command -v docker >/dev/null 2>&1; then
      echo "docker=installed"
      v=$(docker version --format '{{.Server.Version}}' 2>/dev/null) && echo "docker_server=$v"
      sudo -n docker version --format '{{.Server.Version}}' >/dev/null 2>&1 && echo "docker_sudo=ok"
      c=$(docker compose version --short 2>/dev/null || sudo -n docker compose version --short 2>/dev/null) && echo "compose=$c"
    else echo "docker=missing"; fi
    [ -c /dev/net/tun ] && echo "tun=yes" || echo "tun=no"
    if command -v ss >/dev/null 2>&1; then echo "udp_listen=$(ss -Huln 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un | tr '\n' ',')"; fi
    if command -v systemctl >/dev/null 2>&1; then
      systemctl is-active --quiet firewalld 2>/dev/null && echo "firewall=firewalld"
      systemctl is-active --quiet ufw 2>/dev/null && echo "firewall=ufw"
    fi
    dev=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
    [ -n "$dev" ] && echo "lan=$(ip -4 -o addr show dev "$dev" 2>/dev/null | awk '{print $4; exit}')"
    # The directory is root-only (0700): its files are invisible without sudo, the directory is not.
    echo "kernel=$(uname -r)"
    [ -r /etc/os-release ] && echo "distro_id=${ID:-}" && echo "distro_version=${VERSION_ID:-}"
    command -v systemd-detect-virt >/dev/null 2>&1 && echo "virt=$(systemd-detect-virt 2>/dev/null || true)"
    [ -d /proc/vz ] && [ ! -d /proc/bc ] && echo "virt=openvz"
    [ -d /opt/wiretunnels-server ] && echo "installed=yes"
    [ -x /usr/local/libexec/wiretunnels/wtctl ] && v=$(sudo -n /usr/local/libexec/wiretunnels/wtctl version 2>/dev/null) && echo "helper=yes" && echo "helper_version=$v"
    echo "end=ok"
    """#
}

// MARK: - This Mac as the server

/// wtd on this Mac, in Docker Desktop. The commands are the ones sent to a Linux server: only
/// their directory changes, and they run as the user.
nonisolated enum LocalServer {
    static var directory: String {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".wiretunnels-server").path
    }

    static func localize(_ text: String) -> String {
        text.replacingOccurrences(of: ServerSetup.quote(ServerSetup.directory), with: ServerSetup.quote(directory))
            .replacingOccurrences(of: ServerSetup.directory, with: directory)
    }

    /// An app has almost no PATH. The context keeps the commands on Docker Desktop even when
    /// another engine is the default.
    static var environment: [String: String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return ["PATH": "/Applications/Docker.app/Contents/Resources/bin:\(home)/.docker/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                "DOCKER_CONTEXT": "desktop-linux", "DOCKER_HOST": ""]
    }

    /// The read-only look of the "Checks" step, for macOS.
    static let probeScript = #"""
    echo "local=yes"
    echo "os=$(uname -s)"
    echo "arch=$(uname -m)"
    echo "distro=macOS $(sw_vers -productVersion)"
    if [ -d /Applications/Docker.app ]; then
      echo "docker=installed"
      v=$(docker version --format '{{.Server.Version}}' 2>/dev/null) && echo "docker_server=$v"
      c=$(docker compose version --short 2>/dev/null) && echo "compose=$c"
      [ -n "$(docker ps -a --filter 'name=^/wtd$' --format '{{.Names}}' 2>/dev/null)" ] && echo "container=taken"
    else echo "docker=missing"; fi
    echo "udp_listen=$(lsof -nP -iUDP 2>/dev/null | awk 'NR > 1 { print $9 }' | sed -e 's/->.*//' -ne 's/.*:\([0-9][0-9]*\)$/\1/p' | sort -un | tr '\n' ',')"
    dev=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2 }')
    case "$dev" in en*) ;; *) dev=en0 ;; esac
    a=$(ipconfig getifaddr "$dev" 2>/dev/null) && echo "lan_ip=$a" && echo "lan_mask=$(ipconfig getoption "$dev" subnet_mask 2>/dev/null)"
    [ -d '/opt/wiretunnels-server' ] && echo "installed=yes"
    echo "end=ok"
    """#

    /// This Mac's own tunnel to the server it runs: over the loopback, so a new LAN address does
    /// not break it, and carrying only the VPN range with no DNS. Internet or the home network
    /// through this tunnel would send the server's own traffic back into itself.
    static func thisMacConfig(_ config: WTDClientConfig, subnet: String) -> WTDClientConfig {
        let port = config.endpoint.split(separator: ":").last.map(String.init) ?? "51820"
        return WTDClientConfig(address: config.address, dns: [], serverPublicKey: config.serverPublicKey,
                               endpoint: "127.0.0.1:\(port)", allowedIPs: [subnet],
                               persistentKeepalive: config.persistentKeepalive)
    }
}

// MARK: - What the checks found

nonisolated struct ServerProbe: Equatable {
    var os = "", arch = "", distro = ""
    var sudo = "missing"
    var docker = false
    var dockerServer: String?
    var dockerViaSudo = false
    var compose: String?
    var tun = false
    var udpListening: Set<Int> = []
    var firewall: String?
    /// The server's own address on its LAN, e.g. 192.168.1.10/24.
    var lanAddress: String?
    var alreadyInstalled = false
    /// wtctl answers through sudo without a password: the dedicated "wiretunnels" user.
    var helper = false
    /// What that wtctl says its version is.
    var helperVersion: Int?
    var helperOutdated: Bool { helper && (helperVersion.map { $0 < ServerSetup.wtctlVersion } ?? false) }
    var kernel = ""
    var distroID = ""
    var distroVersion = ""
    /// systemd-detect-virt: none, kvm, vmware, microsoft, xen, lxc, openvz, docker, wsl...
    var virtualization = ""
    var complete = false
    /// The checks ran on this Mac (LocalServer.probeScript).
    var local = false
    var containerTaken = false

    /// This Mac's address on its network, the default one for other devices.
    var lanIP: String? { lanAddress.flatMap { $0.split(separator: "/").first.map(String.init) } }

    static func parse(_ output: String) -> ServerProbe {
        var p = ServerProbe()
        var ip = "", mask = ""
        for line in output.split(whereSeparator: \.isNewline) {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq]), value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            switch key {
            case "os": p.os = value
            case "arch": p.arch = value
            case "distro": p.distro = value
            case "sudo": p.sudo = value
            case "docker": p.docker = value == "installed"
            case "docker_server": p.dockerServer = value.isEmpty ? nil : value
            case "docker_sudo": p.dockerViaSudo = value == "ok"
            case "compose": p.compose = value.isEmpty ? nil : value
            case "tun": p.tun = value == "yes"
            case "udp_listen": p.udpListening = Set(value.split(separator: ",").compactMap { Int($0) })
            case "firewall": p.firewall = value
            case "lan": p.lanAddress = value.isEmpty ? nil : value
            case "installed": p.alreadyInstalled = value == "yes"
            case "helper": p.helper = value == "yes"
            case "helper_version": p.helperVersion = Int(value)
            case "kernel": p.kernel = value
            case "distro_id": p.distroID = value
            case "distro_version": p.distroVersion = value
            case "virt": p.virtualization = value
            case "end": p.complete = value == "ok"
            case "local": p.local = value == "yes"
            case "container": p.containerTaken = value == "taken"
            case "lan_ip": ip = value
            case "lan_mask": mask = value
            default: break
            }
        }
        if !ip.isEmpty, let m = IPv4Prefix(mask + "/32") { p.lanAddress = "\(ip)/\(m.address.nonzeroBitCount)" }
        return p
    }

    /// The LAN of the server as a network (192.168.1.10/24 -> 192.168.1.0/24), when private.
    var lanPrefix: String? {
        guard let lan = lanAddress, let slash = lan.firstIndex(of: "/"), let bits = Int(lan[lan.index(after: slash)...]),
              let host = IPv4Prefix(String(lan[..<slash]) + "/32") else { return nil }
        let mask: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        let net = host.address & mask
        let text = [24, 16, 8, 0].map { String((net >> UInt32($0)) & 255) }.joined(separator: ".") + "/\(bits)"
        guard let prefix = IPv4Prefix(text), prefix.isPrivate, bits >= 8 else { return nil }
        return text
    }

    var architectureSupported: Bool { ["x86_64", "amd64", "aarch64", "arm64"].contains(arch) }
}

/// One line of the checks list.
nonisolated struct ServerCheck: Identifiable, Equatable {
    enum Level: Int, Comparable { case ok, warn, blocker
        static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }
    }
    let id: String
    let title: String
    let level: Level
    let detail: String
    /// A fix the app can apply with one click, if any.
    var fix: ServerFix?
}

nonisolated enum ServerFix: Equatable {
    case openFirewall(String) // "firewalld" or "ufw"
    /// A previous installation (an install that stopped, or a server set up from another Mac).
    case removeExisting
    /// Docker or Compose is missing on a system install-docker.sh supports.
    case installDocker
}

nonisolated extension ServerProbe {
    /// The systems install-docker.sh supports, by /etc/os-release.
    var canInstallDocker: Bool {
        guard let major = Int(distroVersion.split(separator: ".").first ?? "") else { return false }
        switch distroID {
        case "debian": return major >= 11
        case "ubuntu": return major >= 20
        case "almalinux", "rocky", "rhel", "centos": return major >= 8
        default: return false
        }
    }

    /// Kernel and virtualization: OpenVZ and very old kernels cannot run Docker at all.
    var machineCheck: ServerCheck {
        let kernelParts = kernel.split(whereSeparator: { !$0.isNumber }).prefix(2).compactMap { Int($0) }
        let tooOld = kernelParts.count == 2 && (kernelParts[0], kernelParts[1]) < (3, 10)
        let kind: String
        switch virtualization {
        case "": kind = "Machine"
        case "none": kind = "Physical machine"
        case "openvz": kind = "OpenVZ container"
        case "lxc", "lxc-libvirt": kind = "LXC container"
        case "docker", "podman", "container-other": kind = "Container"
        case "wsl": kind = "WSL"
        default: kind = "Virtual machine (\(virtualization))"
        }
        let what = kernel.isEmpty ? kind : "\(kind), kernel \(kernel)"
        if virtualization == "openvz" {
            return ServerCheck(id: "machine", title: "Machine", level: .blocker,
                               detail: "\(what). OpenVZ containers cannot run Docker or create the VPN device. Ask your provider for a KVM server")
        }
        if tooOld {
            return ServerCheck(id: "machine", title: "Machine", level: .blocker, detail: "\(what). Docker needs kernel 3.10 or later: update the system")
        }
        if ["lxc", "lxc-libvirt", "docker", "podman", "container-other"].contains(virtualization) {
            return ServerCheck(id: "machine", title: "Machine", level: .warn,
                               detail: "\(what). Docker inside a container works only if the host allows it (nesting); a virtual machine is safer")
        }
        return ServerCheck(id: "machine", title: "Machine", level: .ok, detail: what)
    }

    func checks(plan: ServerPlan) -> [ServerCheck] {
        var out: [ServerCheck] = []
        guard complete else {
            return [ServerCheck(id: "probe", title: "The server did not answer the checks", level: .blocker,
                                detail: "The check script stopped early. The server may not be a standard Linux system.")]
        }
        if local { return localChecks(plan: plan) }
        let system = distro.isEmpty ? os : distro
        out.append(os == "Linux" && architectureSupported
            ? ServerCheck(id: "system", title: "System", level: .ok, detail: "\(system), \(arch)")
            : ServerCheck(id: "system", title: "System", level: .blocker,
                          detail: "\(system) \(arch): wtd runs on Linux, on x86_64 or arm64"))
        switch helper ? "helper" : sudo {
        case "helper" where helperOutdated:
            out.append(ServerCheck(id: "sudo", title: "Administrator rights", level: .blocker,
                                   detail: "The WireTunnels tools on the server are out of date and have a known security problem. Go back, log in as an administrator and choose “Create it for me…” to update them"))
        case "helper": out.append(ServerCheck(id: "sudo", title: "Administrator rights", level: .ok,
                                              detail: "Dedicated user: it may run only WireTunnels' wtctl as root, without a password"))
        case "root": out.append(ServerCheck(id: "sudo", title: "Administrator rights", level: .ok, detail: "Logged in as root"))
        case "passwordless": out.append(ServerCheck(id: "sudo", title: "Administrator rights", level: .ok, detail: "sudo without a password"))
        case "password": out.append(ServerCheck(id: "sudo", title: "Administrator rights", level: .warn,
                                                detail: "sudo asks for your password: you will type it before installing. It is used for this session only and never saved"))
        default: out.append(ServerCheck(id: "sudo", title: "Administrator rights", level: .blocker,
                                        detail: "This user is not root and sudo is not available"))
        }
        out.append(machineCheck)
        if !docker {
            out.append(canInstallDocker
                ? ServerCheck(id: "docker", title: "Docker", level: .blocker,
                              detail: "Docker is not installed. WireTunnels can install Docker Engine and Compose from Docker's own repository",
                              fix: .installDocker)
                : ServerCheck(id: "docker", title: "Docker", level: .blocker,
                              detail: "Docker is not installed, and WireTunnels installs it only on Debian 11+, Ubuntu 20.04+ and AlmaLinux, Rocky, RHEL or CentOS 8+. Install Docker Engine for \(system) (docs.docker.com/engine/install), then check again"))
        } else if dockerServer == nil && !dockerViaSudo && sudo != "password" {
            out.append(ServerCheck(id: "docker", title: "Docker", level: .blocker, detail: "Docker is installed but not running. Start it, then check again"))
        } else {
            out.append(ServerCheck(id: "docker", title: "Docker", level: .ok, detail: dockerServer.map { "Docker \($0)" } ?? "Docker installed"))
        }
        if docker {
            out.append(compose != nil
                ? ServerCheck(id: "compose", title: "Docker Compose", level: .ok, detail: "Compose \(compose!)")
                : ServerCheck(id: "compose", title: "Docker Compose", level: .blocker,
                              detail: canInstallDocker ? "The Compose plugin is missing. WireTunnels can install it from Docker's own repository"
                                                       : "The Compose plugin is missing. Install docker-compose-plugin, then check again",
                              fix: canInstallDocker ? .installDocker : nil))
        }
        out.append(tun
            ? ServerCheck(id: "tun", title: "Network device for the VPN", level: .ok, detail: "/dev/net/tun is available")
            : ServerCheck(id: "tun", title: "Network device for the VPN", level: .blocker,
                          detail: "/dev/net/tun is missing. Some container hosts (OpenVZ, LXC) do not offer it; ask your provider"))
        let busy = (plan.listenPort...(plan.listenPort + 9)).filter { udpListening.contains($0) }
        if busy.isEmpty {
            out.append(ServerCheck(id: "port", title: "UDP ports \(plan.udpPorts)", level: .ok, detail: "Free"))
        } else if alreadyInstalled {
            // Most likely the previous installation's own ports: removing it frees them.
            out.append(ServerCheck(id: "port", title: "UDP ports \(plan.udpPorts)", level: .warn,
                                   detail: "In use, probably by the existing installation below. Removing it frees them"))
        } else {
            out.append(ServerCheck(id: "port", title: "UDP ports \(plan.udpPorts)", level: .blocker,
                                   detail: "Already in use: \(busy.map(String.init).joined(separator: ", ")). Choose another port in the next step"))
        }
        if let firewall {
            out.append(ServerCheck(id: "firewall", title: "Firewall", level: .warn,
                                   detail: "\(firewall) is on and may block the VPN port. WireTunnels can open UDP \(plan.udpPorts)",
                                   fix: .openFirewall(firewall)))
        } else {
            out.append(ServerCheck(id: "firewall", title: "Firewall", level: .ok,
                                   detail: "No firewall service found. A cloud firewall at your provider still needs UDP \(plan.udpPorts) open"))
        }
        if alreadyInstalled {
            out.append(ServerCheck(id: "installed", title: "Existing installation", level: .blocker,
                                   detail: "WireTunnels is already installed here, from another Mac or from an install that stopped. Add it to manage it from this Mac too, with its own access and device; nothing on the server changes. Or remove it to start again: its devices and data are deleted",
                                   fix: .removeExisting))
        }
        return out
    }
}

nonisolated extension ServerProbe {
    /// The checks for wtd on this Mac: Docker Desktop, the ports, an installation already there.
    func localChecks(plan: ServerPlan) -> [ServerCheck] {
        var out = [architectureSupported
            ? ServerCheck(id: "system", title: "System", level: .ok, detail: "\(distro), \(arch)")
            : ServerCheck(id: "system", title: "System", level: .blocker, detail: "wtd runs on x86_64 or arm64, not \(arch)")]
        if !docker {
            out.append(ServerCheck(id: "docker", title: "Docker Desktop", level: .blocker,
                                   detail: "Docker Desktop is not installed. Install it from docker.com, open it once, then check again"))
        } else if let version = dockerServer, compose != nil {
            out.append(ServerCheck(id: "docker", title: "Docker Desktop", level: .ok, detail: "Docker \(version), Compose \(compose!)"))
        } else {
            out.append(ServerCheck(id: "docker", title: "Docker Desktop", level: .blocker,
                                   detail: "Docker Desktop is not running. Open it, wait until it says it is running, then check again"))
        }
        let busy = (plan.listenPort...(plan.listenPort + 9)).filter { udpListening.contains($0) }
        if busy.isEmpty {
            out.append(ServerCheck(id: "port", title: "UDP ports \(plan.udpPorts)", level: .ok, detail: "Free"))
        } else if alreadyInstalled {
            out.append(ServerCheck(id: "port", title: "UDP ports \(plan.udpPorts)", level: .warn,
                                   detail: "In use, probably by the existing installation below. Removing it frees them"))
        } else {
            out.append(ServerCheck(id: "port", title: "UDP ports \(plan.udpPorts)", level: .blocker,
                                   detail: "Already in use: \(busy.map(String.init).joined(separator: ", ")). Choose another port in the next step"))
        }
        if containerTaken && !alreadyInstalled {
            out.append(ServerCheck(id: "container", title: "Container name", level: .blocker,
                                   detail: "Docker already has a container called wtd. Remove or rename it, then check again"))
        }
        out.append(ServerCheck(id: "awake", title: "While this Mac sleeps", level: .warn,
                               detail: "Devices connect only while this Mac is on and awake and Docker Desktop is running. Set Docker Desktop to start when you sign in"))
        if alreadyInstalled {
            out.append(ServerCheck(id: "installed", title: "Existing installation", level: .blocker,
                                   detail: "WireTunnels is already installed on this Mac. Add it to manage it again, or remove it to start over: its devices and data are deleted",
                                   fix: .removeExisting))
        }
        return out
    }
}

// MARK: - Commands run on the server

/// A fixed command with validated parameters, run through sh on the server.
nonisolated struct RemoteCommand: Equatable {
    let summary: String
    let script: String
    var stdin: String? = nil
    var needsRoot = true
    /// The same step as a wtctl action, for the dedicated user; nil when wtctl has no such action.
    var helper: [String]? = nil

    static let wtctlPath = "/usr/local/libexec/wiretunnels/wtctl"

    /// What runs on the server for this sudo mode, and the bytes for its standard input.
    func wrapped(_ sudo: SudoMode) -> (command: String, stdin: String?) {
        let inner = "sh -c " + ServerSetup.quote(script)
        guard needsRoot else { return (inner, stdin) }
        switch sudo {
        case .root: return (inner, stdin)
        case .passwordless: return ("sudo -n " + inner, stdin)
        // -k: always ask. With cached credentials sudo would not read the password, and the
        // password line would reach the command's input (a file being written) instead.
        case .password(let password): return ("sudo -k -S -p '' " + inner, password + "\n" + (stdin ?? ""))
        case .helper:
            // A step without a wtctl action fails on the server, visibly, instead of running as root.
            guard let helper else { return ("echo 'wtctl has no action for: \(summary)' >&2; exit 64", nil) }
            return ((["sudo", "-n", Self.wtctlPath] + helper.map(ServerSetup.quote)).joined(separator: " "), stdin)
        }
    }
}

nonisolated extension ServerSetup {
    static let updateScriptName = "wtd-update.sh"
    /// Checks the image's signature on the server before it is written to .env.
    static let verifyScriptName = "wtd-verify.sh"

    /// The installation, in order. Each command is idempotent enough to retry.
    static func installCommands(plan: ServerPlan, image: String, updateScript: String, openFirewall: String?) -> [RemoteCommand] {
        let dir = quote(directory)
        var c: [RemoteCommand] = [
            RemoteCommand(summary: "Create \(directory)", script: "install -d -m 0700 \(dir)", helper: ["prepare"]),
            RemoteCommand(summary: "Write compose.yaml", script: "umask 077; cat > \(dir)/compose.yaml", stdin: composeYAML,
                          helper: ["write-compose"]),
            RemoteCommand(summary: "Write \(updateScriptName)", script: "umask 077; cat > \(dir)/\(updateScriptName) && chmod 700 \(dir)/\(updateScriptName)",
                          stdin: updateScript, helper: ["write-update"]),
            RemoteCommand(summary: "Write \(verifyScriptName)", script: "umask 077; cat > \(dir)/\(verifyScriptName) && chmod 700 \(dir)/\(verifyScriptName)",
                          stdin: verifyScript, helper: ["write-update"]),
            // .env is written only with the reference wtd-verify.sh prints, pinned by digest.
            // wtctl's write-env does the same for the dedicated user.
            RemoteCommand(summary: "Check wtd's signature and write .env",
                          script: "cd \(dir) && ref=$(sh ./\(verifyScriptName) \(quote(image)) </dev/null) && umask 077 && sed \"s|^WTD_IMAGE=.*|WTD_IMAGE=$ref|\" > .env.tmp && mv -f .env.tmp .env",
                          stdin: envFile(plan, image: image), helper: ["write-env", image, String(plan.listenPort)]),
        ]
        switch openFirewall {
        case "firewalld":
            c.append(RemoteCommand(summary: "Open UDP \(plan.udpPorts) in firewalld",
                                   script: "firewall-cmd --permanent --add-port=\(plan.udpPorts)/udp && firewall-cmd --reload",
                                   helper: ["firewall-open", String(plan.listenPort)]))
        case "ufw":
            c.append(RemoteCommand(summary: "Open UDP \(plan.udpPorts) in ufw",
                                   script: "ufw allow \(plan.listenPort):\(plan.listenPort + 9)/udp",
                                   helper: ["firewall-open", String(plan.listenPort)]))
        default: break
        }
        // Pulled only when missing: an image pinned by digest never changes, and a local test image
        // has no registry to come from.
        c.append(RemoteCommand(summary: "Download wtd (\(image))",
                               script: "cd \(dir) && { docker image inspect \"$(sed -n 's/^WTD_IMAGE=//p' .env | tail -1)\" >/dev/null 2>&1 || docker compose pull --quiet; }",
                               helper: ["pull"]))
        c.append(RemoteCommand(summary: "Start wtd", script: "cd \(dir) && docker compose up -d", helper: ["up"]))
        return c
    }

    static let healthCommand = RemoteCommand(summary: "Ask wtd whether it is healthy",
        script: "cd \(quote(directory)) && docker compose exec -T wtd wtd healthcheck -config \(containerConfig)", helper: ["health"])

    /// One request to wtd's local API, through `wtd api` inside the container.
    static func apiCommand(_ method: String, _ path: String, body: [String: Any]? = nil) -> RemoteCommand {
        let json = body.flatMap { try? JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys]) }.map { String(decoding: $0, as: UTF8.self) }
        return RemoteCommand(summary: "\(method) \(path)",
            script: "cd \(quote(directory)) && docker compose exec -T wtd wtd api -config \(containerConfig) \(method) \(quote(path))",
            stdin: json, helper: ["api", method, path])
    }

    /// A plain explanation for the failures people actually hit, or nil to show the raw output.
    static func explain(command: String, output: String, image: String) -> ServerSetupError? {
        let text = output.lowercased()
        // wtd-verify.sh says why it refused; a failed pull reads like a failed download.
        let refusal = output.split(whereSeparator: \.isNewline).last { $0.hasPrefix("wtd-verify: ") }
        let cannotPull = refusal?.hasPrefix("wtd-verify: cannot pull") == true
        if let refusal, !cannotPull { return .command(command, String(refusal.dropFirst("wtd-verify: ".count))) }
        if command.hasPrefix("Download wtd") || cannotPull {
            if text.contains("denied") || text.contains("manifest unknown") || text.contains("not found") {
                return .command(command, "The server could not download \(image): the image does not exist or is private. Check the image this version of WireTunnels installs")
            }
            if text.contains("no such host") || text.contains("timeout") || text.contains("i/o timeout") {
                return .command(command, "The server could not reach the image registry. Check its internet connection and DNS")
            }
            if text.contains("no space left") { return .command(command, "The server's disk is full") }
        }
        if text.contains("port is already allocated") || text.contains("address already in use") {
            return .command(command, "A UDP port in the range is already used on the server. Go back and choose another port")
        }
        if text.contains("cannot connect to the docker daemon") || text.contains("is the docker daemon running") {
            return .command(command, "Docker is not running on the server")
        }
        if text.contains("incorrect password") || text.contains("sorry, try again") {
            return .command(command, "sudo refused the password. Go back to the checks and type it again")
        }
        return nil
    }

    /// Takes everything down again: containers, volume (store and keys), files, firewall rule.
    static func removeCommands(plan: ServerPlan, firewall: String?) -> [RemoteCommand] {
        var c = [RemoteCommand(summary: "Stop wtd and delete its data",
                               script: "[ -d \(quote(directory)) ] && cd \(quote(directory)) && docker compose down -v --remove-orphans || true",
                               helper: ["down"]),
                 RemoteCommand(summary: "Remove \(directory)", script: "rm -rf \(quote(directory))", helper: ["remove-dir"])]
        if firewall == "firewalld" {
            c.append(RemoteCommand(summary: "Close UDP \(plan.udpPorts) in firewalld",
                                   script: "firewall-cmd --permanent --remove-port=\(plan.udpPorts)/udp; firewall-cmd --reload",
                                   helper: ["firewall-close", String(plan.listenPort)]))
        } else if firewall == "ufw" {
            c.append(RemoteCommand(summary: "Close UDP \(plan.udpPorts) in ufw", script: "ufw delete allow \(plan.listenPort):\(plan.listenPort + 9)/udp || true",
                                   helper: ["firewall-close", String(plan.listenPort)]))
        }
        return c
    }
}

// MARK: - wtd's answers

nonisolated struct WTDNetwork: Decodable, Equatable {
    let id: String
    let name: String
    let subnet: String
    let serverAddress: String
    let serverPublicKey: String
    enum CodingKeys: String, CodingKey { case id, name, subnet, serverAddress = "server_address", serverPublicKey = "server_public_key" }
}

nonisolated struct WTDClientConfig: Decodable, Equatable {
    let address: String
    let dns: [String]
    let serverPublicKey: String
    let endpoint: String
    let allowedIPs: [String]
    let persistentKeepalive: Int
    enum CodingKeys: String, CodingKey {
        case address, dns, endpoint
        case serverPublicKey = "server_public_key", allowedIPs = "allowed_ips", persistentKeepalive = "persistent_keepalive"
    }

    /// Whether every field has the form wtd gives it. They are written as lines of a wg-quick
    /// file, so anything else (a line break above all) could add keys or a whole [Peer].
    var isWellFormed: Bool {
        guard Data(base64Encoded: serverPublicKey)?.count == 32,
              Self.isCIDR(address), dns.allSatisfy(Self.isIPAddress),
              !allowedIPs.isEmpty, allowedIPs.allSatisfy(Self.isCIDR),
              (0...65535).contains(persistentKeepalive),
              let colon = endpoint.lastIndex(of: ":"), let port = Int(endpoint[endpoint.index(after: colon)...]), (1...65535).contains(port)
        else { return false }
        let host = String(endpoint[..<colon])
        if host.hasPrefix("["), host.hasSuffix("]") { return Self.isIPv6(String(host.dropFirst().dropLast())) }
        return ServerSetup.isHost(host)
    }

    private static func isIPv6(_ text: String) -> Bool {
        var raw = in6_addr()
        return text.allSatisfy { $0.isHexDigit || $0 == ":" || $0 == "." } && inet_pton(AF_INET6, text, &raw) == 1
    }

    private static func isIPAddress(_ text: String) -> Bool {
        IPv4Prefix(text + "/32") != nil && text.allSatisfy { $0.isNumber || $0 == "." } || isIPv6(text)
    }

    private static func isCIDR(_ text: String) -> Bool {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, parts[1].allSatisfy({ $0.isASCII && $0.isNumber }), let bits = Int(parts[1]) else { return false }
        let address = String(parts[0])
        var raw = in_addr()
        if address.allSatisfy({ $0.isNumber || $0 == "." }) { return (0...32).contains(bits) && inet_pton(AF_INET, address, &raw) == 1 }
        return (0...128).contains(bits) && isIPv6(address)
    }

    /// A wg-quick configuration for this Mac. The private key was made on this Mac and never left it.
    func wgQuick(privateKey: String) -> String {
        var lines = ["[Interface]", "PrivateKey = \(privateKey)", "Address = \(address)"]
        if !dns.isEmpty { lines.append("DNS = \(dns.joined(separator: ", "))") }
        lines += ["", "[Peer]", "PublicKey = \(serverPublicKey)", "Endpoint = \(endpoint)",
                  "AllowedIPs = \(allowedIPs.joined(separator: ", "))", "PersistentKeepalive = \(persistentKeepalive)", ""]
        return lines.joined(separator: "\n")
    }
}

nonisolated enum WTDResponse {
    struct NetworkBody: Decodable { let network: WTDNetwork }
    struct PeerBody: Decodable {
        struct Peer: Decodable { let id: String; let address: String }
        let peer: Peer
        let clientConfig: WTDClientConfig
        enum CodingKeys: String, CodingKey { case peer, clientConfig = "client_config" }
    }
    struct TokenBody: Decodable {
        struct Token: Decodable { let id: String }
        let token: Token
        let secret: String
    }
    struct ErrorBody: Decodable { let error: String }

    static func decode<T: Decodable>(_ type: T.Type, _ text: String) throws -> T {
        let data = Data(text.utf8)
        if let value = try? JSONDecoder().decode(T.self, from: data) { return value }
        if let e = try? JSONDecoder().decode(ErrorBody.self, from: data) { throw ServerSetupError.server(e.error) }
        throw ServerSetupError.server("Unexpected answer from wtd: \(text.prefix(200))")
    }
}

nonisolated enum ServerSetupError: LocalizedError, Equatable {
    case invalid(String)
    case ssh(String)
    case hostKeyUnknown
    case hostKeyChanged
    case authRefused
    case command(String, String)
    case server(String)
    case notHealthy(String)

    var errorDescription: String? {
        switch self {
        case .invalid(let m), .ssh(let m), .server(let m): return m
        case .hostKeyUnknown: return "This server is not known yet: confirm its fingerprint first"
        case .authRefused: return "The server does not accept this Mac's SSH key yet"
        case .hostKeyChanged:
            return "The server's identity changed since the last connection. This can mean someone is intercepting the connection. If you reinstalled the server, remove its old entry from ~/.ssh/known_hosts"
        case .command(let step, let detail): return "\(step) failed: \(detail)"
        case .notHealthy(let line): return "wtd started but is not healthy: \(line)"
        }
    }
}

/// A server set up by this Mac, saved without secrets (the API token is in the Keychain).
nonisolated struct ServerRecord: Codable, Equatable, Identifiable {
    var id = UUID()
    var target: ServerTarget
    var plan: ServerPlan
    var networkID: String
    var serverAddress: String
    var peerID: String
    var tunnelName: String
    var tokenID: String
    var image: String
    var firewallOpened: String?
    var installedAt = Date()
    /// Why the setup did not finish, nil once this Mac reached the server through the tunnel.
    /// The server is saved as soon as it exists, so a failed last step still shows it.
    var setupIssue: String?
    /// Set when this Mac joined someone else's server as a person's device (T8): the card then
    /// shows only that person's devices, through the tunnel, and nothing that needs SSH.
    var memberOf: String?
    /// Set when this Mac joined as an invited administrator: it manages the network through the
    /// tunnel with a token bound to this Mac, and has no SSH access to the machine.
    var invitedAdministrator: Bool?

    var isMember: Bool { memberOf != nil }
    var isLocal: Bool { target.isLocal }
    var hostLabel: String { target.label }
    /// This Mac reaches the machine itself: container, updates, port, recovery kit.
    var hasSSH: Bool { !isMember && invitedAdministrator != true }
    /// This Mac holds an owner's access (made over SSH): only it removes devices and persons,
    /// invites administrators and changes the network.
    var isOwner: Bool { hasSSH }
}

nonisolated extension ServerSetup {
    /// How this Mac reaches `host` right now: its IPv4 address and the interface macOS would use.
    /// Blocking (DNS and `route`): call it off the main actor. Nil when it cannot tell.
    static func endpointRoute(host: String) -> EndpointRoute? {
        guard let address = ipv4(of: host) else { return nil }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/sbin/route")
        process.arguments = ["-n", "get", address]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        do { try process.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard let name = routeInterface(String(decoding: data, as: UTF8.self)) else { return nil }
        return EndpointRoute(address: address, interfaceName: name)
    }

    /// Whether traffic for the server leaves through the tunnel that has `tunnelAddresses`:
    /// the route's interface is a utun carrying one of them.
    static func leavesThroughTunnel(routeInterface: String?, interfaceAddresses: [String], tunnelAddresses: [String]) -> Bool {
        guard let routeInterface, routeInterface.hasPrefix("utun") else { return false }
        let own = Set(tunnelAddresses.compactMap { $0.split(separator: "/").first.map { $0.trimmingCharacters(in: .whitespaces) } })
        return interfaceAddresses.contains { own.contains($0) }
    }

    /// The `interface:` line of `route -n get`.
    static func routeInterface(_ output: String) -> String? {
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("interface:") {
                let name = trimmed.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
                return name.isEmpty ? nil : name
            }
        }
        return nil
    }

    private static func ipv4(of host: String) -> String? {
        if IPv4Prefix(host + "/32") != nil { return host }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else { return nil }
        defer { freeaddrinfo(result) }
        var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(first.pointee.ai_addr, first.pointee.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
        return String(cString: buffer)
    }
}
