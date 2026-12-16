import Foundation
import NetworkExtension
import Security
import os

private let log = Logger(subsystem: "com.fmdigitech.WireTunnels.splitproxy", category: "proxy")
private let refused = NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.refused.rawValue)

/// Sends the flows of the chosen apps that are headed into a tunnel (a destination inside its
/// AllowedIPs) out of that tunnel's interface, and leaves every other flow to the system.
/// The app sets `apps` (signing identifier -> rules, see `AppSplit.Rule`); a rule with an empty
/// interface means its tunnel is down, and the flows it matches are refused rather than let out
/// of the normal network. See SocketIO.swift for how sockets are waited on.
@objc(TransparentProxy)
final class TransparentProxy: NETransparentProxyProvider {
    private var apps: [String: [AppSplit.Rule]] = [:]

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        let config = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        let stored = config["apps"] as? [String: [[String: Any]]] ?? [:]
        apps = stored.mapValues { $0.compactMap(AppSplit.Rule.init(plist:)) }
        log.info("start apps=\(self.apps.keys.sorted(), privacy: .public)")
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = [
            NENetworkRule(remoteNetwork: nil, remotePrefix: 0, localNetwork: nil, localPrefix: 0,
                          protocol: .any, direction: .outbound)
        ]
        setTunnelNetworkSettings(settings, completionHandler: completionHandler)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        log.info("stop reason=\(reason.rawValue)")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        var app = flow.metaData.sourceAppSigningIdentifier
        var chosen = AppSplit.rules(forApp: app, in: apps)
        // Not chosen itself, but maybe working for a chosen app: a command typed in a terminal, Safari's networking process.
        if chosen == nil, let owner = owningApp(flow.metaData.sourceAppAuditToken) {
            chosen = AppSplit.rules(forApp: owner, in: apps)
            app = "\(owner) (\(app))"
        }
        guard let rules = chosen else { return false }  // not chosen: the system sends it normally
        if let tcp = flow as? NEAppProxyTCPFlow {
            // Outside every tunnel's ranges: the normal network, as for any app.
            guard let remote = tcp.remoteEndpoint as? NWHostEndpoint,
                  let rule = AppSplit.rule(for: address(of: remote.hostname), in: rules) else { return false }
            let index = rule.interface.isEmpty ? 0 : if_nametoindex(rule.interface)
            guard index != 0 else {
                // Tunnel down: a chosen app must not fall back to the normal network.
                log.error("\(app, privacy: .public) -> \(remote.hostname, privacy: .public): tunnel interface missing, flow blocked")
                tcp.closeReadWithError(refused)
                tcp.closeWriteWithError(refused)
                return true
            }
            DispatchQueue.global().async {
                self.relayTCP(tcp, host: remote.hostname, port: remote.port, index: index, app: app)
            }
            return true
        }
        if let udp = flow as? NEAppProxyUDPFlow {
            // A UDP flow has no single destination: each datagram picks its own way out.
            udp.open(withLocalEndpoint: nil) { error in
                if error == nil { self.udpToSocket(udp, sockets: UDPSockets(), rules: rules, app: app) }
            }
            return true
        }
        return false
    }

    // MARK: TCP

    private func relayTCP(_ flow: NEAppProxyTCPFlow, host: String, port: String, index: UInt32, app: String) {
        func fail(_ code: Int32) {
            log.error("\(app, privacy: .public) -> \(host, privacy: .public):\(port, privacy: .public) failed errno=\(code)")
            flow.closeReadWithError(refused)
            flow.closeWriteWithError(refused)
        }
        guard let address = resolve(host, port, SOCK_STREAM),
              let fd = boundSocket(family: address.family, type: SOCK_STREAM, index: index) else { return fail(errno) }
        connectSocket(fd, to: address.data) { error in
            guard error == 0 else { close(fd); return fail(error) }
            log.info("\(app, privacy: .public) -> \(host, privacy: .public):\(port, privacy: .public) TCP via utun index \(index)")
            flow.open(withLocalEndpoint: nil) { error in
                if error != nil { close(fd); return }
                // Each direction owns a descriptor, so one finishing cannot hand the other a reused number.
                let writeFD = dup(fd)
                self.tcpToSocket(flow, fd: writeFD)
                self.socketToTCP(fd: fd, flow: flow)
            }
        }
    }

    private func tcpToSocket(_ flow: NEAppProxyTCPFlow, fd: Int32) {
        flow.readData { data, error in
            guard let data, !data.isEmpty, error == nil else {
                // An app that vanished takes the whole connection down; a finished upload only its own half.
                shutdown(fd, error == nil ? SHUT_WR : SHUT_RDWR)
                close(fd)
                return
            }
            sendAll(fd, data) { sent in
                if sent { return self.tcpToSocket(flow, fd: fd) }
                flow.closeReadWithError(nil)
                close(fd)
            }
        }
    }

    private func socketToTCP(fd: Int32, flow: NEAppProxyTCPFlow) {
        whenReady(fd) {
            var buffer = [UInt8](repeating: 0, count: 65_536)
            let count = recv(fd, &buffer, buffer.count, 0)
            if count < 0 && errno == EAGAIN { return self.socketToTCP(fd: fd, flow: flow) }
            guard count > 0 else { flow.closeWriteWithError(nil); close(fd); return }
            flow.write(Data(buffer[0..<count])) { error in
                if error != nil { flow.closeWriteWithError(nil); close(fd); return }
                self.socketToTCP(fd: fd, flow: flow)
            }
        }
    }

    // MARK: UDP

    private func udpToSocket(_ flow: NEAppProxyUDPFlow, sockets: UDPSockets, rules: [AppSplit.Rule], app: String) {
        flow.readDatagrams { datagrams, endpoints, error in
            guard let datagrams, let endpoints, !datagrams.isEmpty, error == nil else {
                sockets.closeAll()
                return
            }
            for (data, endpoint) in zip(datagrams, endpoints) {
                guard let host = endpoint as? NWHostEndpoint,
                      let address = resolve(host.hostname, host.port, SOCK_DGRAM) else { continue }
                // No rule: the normal network (index 0). A rule whose tunnel is down: drop the datagram.
                var index: UInt32 = 0
                if let rule = AppSplit.rule(for: numericHost(address), in: rules) {
                    index = rule.interface.isEmpty ? 0 : if_nametoindex(rule.interface)
                    if index == 0 { continue }
                }
                guard let (fd, isNew) = sockets.socket(family: address.family, index: index, make: {
                    boundSocket(family: address.family, type: SOCK_DGRAM, index: index)
                }) else { continue }
                if isNew {
                    log.info("\(app, privacy: .public) -> \(host.hostname, privacy: .public):\(host.port, privacy: .public) UDP via \(index == 0 ? "the normal network" : "a tunnel", privacy: .public)")
                    self.socketToUDP(fd: fd, sockets: sockets, flow: flow)
                }
                _ = address.data.withUnsafeBytes { raw in
                    data.withUnsafeBytes { payload in
                        sendto(fd, payload.baseAddress, payload.count, 0,
                               raw.baseAddress!.assumingMemoryBound(to: sockaddr.self), socklen_t(raw.count))
                    }
                }
            }
            self.udpToSocket(flow, sockets: sockets, rules: rules, app: app)
        }
    }

    private func socketToUDP(fd: Int32, sockets: UDPSockets, flow: NEAppProxyUDPFlow) {
        sockets.whenReadable(fd) {
            var buffer = [UInt8](repeating: 0, count: 65_536)
            var storage = sockaddr_storage()
            var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &storage) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &length) }
            }
            guard count > 0, let sender = endpoint(&storage, length) else { return }
            flow.writeDatagrams([Data(buffer[0..<count])], sentBy: [sender]) { error in
                if error == nil { self.socketToUDP(fd: fd, sockets: sockets, flow: flow) }
            }
        }
    }
}

/// The sockets of one UDP flow, one per way out (a tunnel's interface index, or 0 for the normal
/// network) and address family.
private final class UDPSockets {
    private var fds: [String: Int32] = [:]
    private var waiting: [Int32: DispatchSourceProtocol] = [:]
    private let lock = NSLock()

    func socket(family: Int32, index: UInt32, make: () -> Int32?) -> (Int32, Bool)? {
        lock.lock()
        defer { lock.unlock() }
        let key = "\(family)/\(index)"
        if let fd = fds[key] { return (fd, false) }
        guard let fd = make() else { return nil }
        fds[key] = fd
        return (fd, true)
    }

    /// Calls `then` when `fd` has a datagram, unless the flow ended first.
    func whenReadable(_ fd: Int32, _ then: @escaping () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        guard fds.values.contains(fd) else { return }  // closed
        waiting[fd] = whenReady(fd) {
            self.lock.lock()
            self.waiting[fd] = nil
            let open = self.fds.values.contains(fd)
            self.lock.unlock()
            if open { then() } else { close(fd) }
        }
    }

    func closeAll() {
        lock.lock()
        defer { lock.unlock() }
        // A socket being waited on is closed by its source, once that has let go of it.
        for fd in fds.values {
            if let source = waiting[fd] { source.cancel() } else { close(fd) }
        }
        fds.removeAll()
    }
}

// MARK: Owner

private typealias ResponsiblePID = @convention(c) (pid_t) -> pid_t

// Private libSystem call (the one behind macOS privacy prompts): the app a process works for.
private let responsiblePID = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_get_pid_responsible_for_pid")
    .map { unsafeBitCast($0, to: ResponsiblePID.self) }

/// The signing identifier of the app responsible for the process that opened a flow.
private func owningApp(_ auditToken: Data?) -> String? {
    guard let auditToken, auditToken.count == MemoryLayout<audit_token_t>.size, let responsiblePID else { return nil }
    let pid = responsiblePID(pid_t(bitPattern: auditToken.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }.val.5))
    var code: SecCode?
    var staticCode: SecStaticCode?
    var info: CFDictionary?
    guard pid > 1,
          SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess, let code,
          SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
          SecCodeCopySigningInformation(staticCode, [], &info) == errSecSuccess else { return nil }
    return (info as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String
}

// MARK: Sockets

/// `host` as an IP address, looking it up when an app connects by name: ranges only match addresses.
// shortcut: blocks the flow callback for one lookup (usually cached by the app's own); resolve off the callback if flows stall.
private func address(of host: String) -> String {
    resolve(host, "0", SOCK_STREAM).map(numericHost) ?? host
}

private func numericHost(_ address: (family: Int32, data: Data)) -> String {
    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    _ = address.data.withUnsafeBytes {
        getnameinfo($0.baseAddress!.assumingMemoryBound(to: sockaddr.self), socklen_t($0.count),
                    &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
    }
    return String(cString: host)
}

private func resolve(_ host: String, _ port: String, _ type: Int32) -> (family: Int32, data: Data)? {
    var hints = addrinfo()
    hints.ai_socktype = type
    var result: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, port, &hints, &result) == 0, let info = result else { return nil }
    defer { freeaddrinfo(result) }
    return (info.pointee.ai_family, Data(bytes: info.pointee.ai_addr, count: Int(info.pointee.ai_addrlen)))
}

/// A socket that can only leave through one interface (IP_BOUND_IF / IPV6_BOUND_IF); index 0 means no restriction.
private func boundSocket(family: Int32, type: Int32, index: UInt32) -> Int32? {
    let fd = socket(family, type, 0)
    guard fd >= 0 else { return nil }
    if index == 0 { return fd }  // no interface: the normal network
    var value = index
    let size = socklen_t(MemoryLayout<UInt32>.size)
    let result = family == AF_INET6
        ? setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &value, size)
        : setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &value, size)
    guard result == 0 else { close(fd); return nil }
    return fd
}

private func endpoint(_ storage: inout sockaddr_storage, _ length: socklen_t) -> NWHostEndpoint? {
    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    var port = [CChar](repeating: 0, count: Int(NI_MAXSERV))
    let status = withUnsafePointer(to: &storage) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getnameinfo($0, length, &host, socklen_t(host.count), &port, socklen_t(port.count),
                        NI_NUMERICHOST | NI_NUMERICSERV)
        }
    }
    return status == 0 ? NWHostEndpoint(hostname: String(cString: host), port: String(cString: port)) : nil
}
