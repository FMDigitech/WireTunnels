// The named actions of the developer control (DevControl.swift): developer builds only.
#if WT_DEV_CONTROL
import Foundation

private struct DevError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

@MainActor
final class DevCommands {
    static let shared = DevCommands()
    private var setup = ServerSetupModel()
    private var cards: [UUID: ServerCardModel] = [:]

    private func appManager() throws -> TunnelManager {
        guard let manager = AppIntentBridge.tunnelManager else { throw DevError("The app is not ready") }
        return manager
    }

    private func text(_ request: [String: Any], _ key: String) throws -> String {
        guard let value = request[key] as? String, !value.isEmpty else { throw DevError("This command needs \(key)") }
        return value
    }

    private func tunnel(_ request: [String: Any], _ key: String = "tunnel") throws -> Tunnel {
        let name = try text(request, key)
        guard let found = try appManager().tunnels.first(where: { $0.name == name }) else { throw DevError("No tunnel named \(name)") }
        return found
    }

    private func chain(_ request: [String: Any]) throws -> HopChain {
        let exit = try tunnel(request, "exit")
        guard let found = try appManager().hopChains.first(where: { $0.exitTunnelID == exit.id }) else { throw DevError("No chain with this exit") }
        return found
    }

    func run(_ request: [String: Any]) async throws -> Any {
        let command = request["cmd"] as? String ?? ""
        let manager = try appManager()
        switch command.split(separator: ".").first.map(String.init) ?? "" {
        case "status":
            await manager.refreshStatus(reportError: false)
            return try status()
        case "logs":
            return Array(LogService.shared.logLines.suffix(request["lines"] as? Int ?? 80))
        case "tunnel":
            switch command {
            case "tunnel.connect": await manager.connectTunnel(try tunnel(request))
            case "tunnel.disconnect": await manager.disconnectTunnel(try tunnel(request))
            case "tunnel.reconnect": await manager.reconnectTunnel(try tunnel(request))
            case "tunnel.import":
                let content = try String(contentsOfFile: text(request, "path"), encoding: .utf8)
                try await manager.createTunnel(name: text(request, "name"), configContent: content)
            case "tunnel.delete": manager.deleteTunnel(try tunnel(request))
            case "tunnel.killswitch": manager.updateKillSwitch(for: try tunnel(request), enabled: request["enabled"] as? Bool ?? false)
            default: throw DevError("Unknown command \(command)")
            }
            return try status()
        case "chain":
            switch command {
            case "chain.add": manager.addHopChain(hopTunnelID: try tunnel(request, "hop").id, exitTunnelID: try tunnel(request, "exit").id)
            case "chain.connect": await manager.connectHopChain(try chain(request))
            case "chain.disconnect": await manager.disconnectHopChain(try chain(request))
            case "chain.remove": manager.removeHopChain(try chain(request))
            default: throw DevError("Unknown command \(command)")
            }
            return try status()
        case "setup":
            return try await assistant(command, request)
        case "ports":
            return try await ports(command, request)
        case "net", "check", "doctor":
            return try await network(command, request)
        case "machines":
            return try await machines(command, request)
        case "profile":
            return try await profile(command, request)
        case "join":
            return try await join(command, request)
        case "server":
            if command == "server.list" {
                return ServerSetupModel().servers.map {
                    ["id": $0.id.uuidString, "host": $0.target.host, "user": $0.target.user, "network": $0.plan.networkName,
                     "address": $0.serverAddress, "tunnel": $0.tunnelName, "image": $0.image, "issue": $0.setupIssue ?? ""]
                }
            }
            return try await card(command, request)
        default:
            throw DevError("Unknown command \(command)")
        }
    }

    /// The server assistant, step by step, with the same model as its window.
    private func assistant(_ command: String, _ request: [String: Any]) async throws -> Any {
        switch command {
        case "setup.start":
            // A new model: its list of servers must not be older than the file.
            setup = ServerSetupModel()
            if request["local"] as? Bool == true {
                setup.plan = ServerPlan()
                await setup.useThisMac()
                break
            }
            setup.target = ServerTarget(host: try text(request, "host"), user: try text(request, "user"))
            if let port = request["sshPort"] as? Int { setup.target.port = port }
            setup.plan = ServerPlan()
            await setup.connect()
        case "setup.trust": await setup.trustHostKeys()
        case "setup.set":
            if let value = request["network"] as? String { setup.plan.networkName = value }
            if let value = request["subnet"] as? String { setup.plan.subnet = value }
            if let value = request["port"] as? Int { setup.plan.listenPort = value }
            if let value = request["endpoint"] as? String { setup.plan.endpointHost = value }
            if let value = request["device"] as? String { setup.plan.deviceName = value }
            if let value = request["internet"] as? Bool { setup.plan.access.internet = value }
            if let value = request["home"] as? Bool { setup.plan.access.homeNetwork = value }
            if let value = request["peers"] as? Bool { setup.plan.access.peerToPeer = value }
            if let value = request["sudoPassword"] as? String { setup.sudoPassword = value }
            if let path = request["kit"] as? String {
                let data = try Data(contentsOf: URL(fileURLWithPath: path))
                let (contents, label) = try RecoveryKit.open(data, passphrase: text(request, "passphrase"))
                setup.restoreKit = contents
                setup.restoreLabel = label
            }
            await setup.recheck()
        case "setup.installDocker": await setup.installDocker()
        case "setup.install": await setup.install(tunnels: try appManager())
        case "setup.undo": await setup.undo(tunnels: try appManager())
        case "setup.state": break
        default: throw DevError("Unknown command \(command)")
        }
        return [
            "step": setup.step.title, "busy": setup.busy, "error": setup.error ?? "",
            "needsKey": setup.serverNeedsKey, "needsSudoPassword": setup.needsSudoPassword,
            "hostKeys": setup.hostKeys.map(\.fingerprint),
            "checks": setup.checks.map { String(describing: $0) },
            "plan": ["network": setup.plan.networkName, "subnet": setup.plan.subnet, "port": setup.plan.listenPort,
                     "endpoint": setup.plan.endpointHost, "device": setup.plan.deviceName] as [String: Any],
            "progress": setup.progress.map { "\($0.summary): \($0.state)" },
        ] as [String: Any]
    }

    /// The server card's actions, on the server that has the network.
    private func card(_ command: String, _ request: [String: Any]) async throws -> Any {
        let name = try text(request, "network")
        let host = request["host"] as? String
        let store = ServerSetupModel()
        guard let record = store.servers.first(where: { $0.plan.networkName == name && (host == nil || $0.target.host == host) }) else {
            throw DevError("No server with the network \(name)")
        }
        let model = cards[record.id] ?? ServerCardModel(record: record, onChange: { ServerSetupModel().save($0) }, onRemove: { ServerSetupModel().forget($0) })
        cards[record.id] = model
        let manager = try appManager()
        let active = manager.tunnels.first { $0.name == model.record.tunnelName }?.isActive == true
        var extra: [String: Any] = [:]
        switch command {
        case "server.refresh": await model.refresh(tunnelActive: active)
        case "server.container": await model.checkContainer()
        case "server.logs": await model.loadLogs(lines: request["lines"] as? Int ?? 100)
        case "server.restart": await model.restart(tunnelActive: active)
        case "server.update": await model.update(tunnelActive: active)
        case "server.uninstall":
            await model.uninstall(tunnels: manager)
            cards[record.id] = nil
        case "server.kit":
            await model.makeRecoveryKit(passphrase: try text(request, "passphrase"))
            if let data = model.kitData {
                let path = try text(request, "path")
                guard FileManager.default.createFile(atPath: path, contents: data, attributes: [.posixPermissions: 0o600]) else {
                    throw DevError("Could not write the kit")
                }
                model.kitData = nil
                extra["kit"] = path
            }
        case "server.port": await model.setListenPort(request["port"] as? Int ?? 0, tunnels: manager)
        case "server.endpoint": await model.setEndpoint(try text(request, "endpoint"))
        case "server.diagnose": await model.diagnose(tunnels: manager)
        case "server.sudo":
            model.sudoPassword = try text(request, "sudoPassword")
            await model.submitSudoPassword()
        case "server.useport": await model.useServerPort(request["port"] as? Int ?? 0, tunnels: manager)
        case "server.updates":
            await model.refresh(tunnelActive: active)
            await model.checkForUpdates()
            extra["updates"] = plain(model.updateStatus as Any)
        case "server.monitor":
            await model.refreshMonitor()
            extra["monitor"] = plain([model.host as Any, model.containerStats as Any, model.monitorProblem as Any])
        case "server.activity":
            await model.loadActivity(tunnelActive: active)
            extra["events"] = plain(Array(model.activityEvents.prefix(request["lines"] as? Int ?? 30)))
            extra["activityProblem"] = model.activityProblem ?? ""
        case "server.access":
            var access = model.record.plan.access
            if let value = request["internet"] as? Bool { access.internet = value }
            if let value = request["home"] as? Bool { access.homeNetwork = value }
            if let value = request["peers"] as? Bool { access.peerToPeer = value }
            if let value = request["prefixes"] as? String { access.homePrefixes = value.split(separator: ",").map(String.init) }
            await model.changeAccess(access, tunnels: manager)
            extra["access"] = plain(model.record.plan.access)
        case "server.requests":
            await model.loadRequests()
            await model.loadAdministrators()
            await model.loadPersons()
            extra["requests"] = plain(model.requests)
            extra["administrators"] = plain(model.administrators)
            extra["persons"] = plain(model.persons)
        case "server.addRequest":
            await model.addRequest(code: try text(request, "code"))
            extra["requests"] = plain(model.requests)
        case "server.confirm", "server.reject":
            await model.loadRequests()
            let name = try text(request, "name")
            guard let pending = model.requests.first(where: { $0.name == name }) else { throw DevError("No pending request of \(name)") }
            if command == "server.reject" {
                await model.rejectRequest(pending)
                break
            }
            var owner = ServerCardModel.Owner.myDevice
            switch request["owner"] as? String ?? "mine" {
            case "mine": break
            case "admin": owner = .coAdministrator
            case "person":
                let person = try text(request, "person")
                await model.loadPersons()
                owner = model.persons.first { $0.name == person }.map { .person($0) } ?? .newPerson(person)
            default: throw DevError("owner is mine, admin or person")
            }
            model.answerCode = nil
            await model.confirmRequest(pending, fingerprint: try text(request, "fingerprint"), owner: owner, tunnelActive: active)
            // The answer carries an access token: to a file of this user only, never to the caller.
            if let answer = model.answerCode {
                let path = try text(request, "path")
                try writeSecret(Data(answer.utf8), to: path)
                extra["answer"] = path
                model.answerCode = nil
            }
        case "server.removeAdmin":
            await model.loadAdministrators()
            let name = try text(request, "name")
            guard let admin = model.administrators.first(where: { $0.name == name }) else { throw DevError("No administrator \(name)") }
            await model.removeAdministrator(admin, device: request["device"] as? Bool ?? false, tunnelActive: active)
            extra["administrators"] = plain(model.administrators)
        case "server.disablePerson":
            await model.loadPersons()
            let name = try text(request, "name")
            guard let person = model.persons.first(where: { $0.name == name }) else { throw DevError("No person \(name)") }
            await model.disablePerson(person, tunnelActive: active)
            extra["persons"] = plain(model.persons)
        case "server.device":
            await model.refresh(tunnelActive: active)
            let name = try text(request, "name")
            guard case .online(_, let devices) = model.overview,
                  let device = devices.first(where: { $0.peer.name == name && $0.peer.state != "revoked" }) else {
                throw DevError("No device \(name)")
            }
            await model.changeDevice(device, action: try text(request, "action"), tunnelActive: active)
        case "server.addDevice":
            // The configuration holds a private key: it is dropped here.
            extra["made"] = await model.addDevice(named: try text(request, "name"), tunnelActive: active) != nil
        case "server.forget":
            await model.forgetOnThisMac(tunnels: manager)
            cards[record.id] = nil
        default: throw DevError("Unknown command \(command)")
        }
        extra["activity"] = model.activity ?? ""
        extra["error"] = model.error ?? ""
        extra["notice"] = model.notice ?? ""
        extra["needsSudoPassword"] = model.needsSudoPassword
        extra["overview"] = String(String(describing: model.overview).prefix(4000))
        extra["container"] = model.container.map { String(describing: $0) } ?? ""
        extra["logs"] = model.logs.suffix(40).map { "\($0.level) \($0.message) \($0.details)" }
        if command == "server.diagnose" {
            extra["diagnosis"] = Mirror(reflecting: model).children
                .filter { ($0.label ?? "").lowercased().contains("diagnos") }
                .map { String(String(describing: $0.value).prefix(6000)) }
        }
        return extra
    }

    private func ports(_ command: String, _ request: [String: Any]) async throws -> Any {
        let ports = try appManager().ports
        ports.includesEveryUser = request["everyUser"] as? Bool ?? false
        await ports.refresh()
        switch command {
        case "ports.list": break
        case "ports.usage": await ports.refreshUsage()
        case "ports.terminate":
            let port = request["port"] as? Int ?? 0
            guard let socket = ports.sockets.first(where: { Int($0.port) == port }) else { throw DevError("Nothing listens on \(port)") }
            if let reason = ports.protectedReason(socket) { return ["refused": reason] }
            await ports.terminate(socket, force: request["force"] as? Bool ?? false)
        case "ports.container", "ports.containerLogs":
            let name = try text(request, "name")
            guard let container = ports.containers.first(where: { $0.name == name }) else { throw DevError("No container \(name)") }
            if command == "ports.containerLogs" { return ["logs": String(await ports.logs(of: container).suffix(4000))] }
            guard let action = PortsManager.ContainerAction(rawValue: try text(request, "action")) else {
                throw DevError("action is start, stop or restart")
            }
            await ports.perform(action, on: container)
        default: throw DevError("Unknown command \(command)")
        }
        return [
            "sockets": plain(ports.sockets), "docker": plain(ports.docker), "usage": plain(ports.usage),
            "firewallOn": plain(ports.firewallIsOn as Any), "everyUserError": ports.everyUserError ?? "",
            "error": ports.errorMessage ?? "", "stubborn": ports.stubborn.map { Int($0) },
        ] as [String: Any]
    }

    private func network(_ command: String, _ request: [String: Any]) async throws -> Any {
        let manager = try appManager()
        let wifi = manager.networkProfiles.currentSSID
        switch command {
        case "net.now", "net.router":
            manager.network.sample()
            if command == "net.router" { await manager.network.checkRouter() }
            return [
                "facts": plain(manager.network.facts as Any), "lostVPN": plain(manager.network.lostVPN as Any),
                "router": manager.network.routerCheck?.text ?? "", "error": manager.network.storageError ?? "",
                "history": plain(Array(manager.network.events.suffix(request["lines"] as? Int ?? 20))),
                "externalVPNs": plain(manager.network.facts?.externalVPNs as Any),
            ] as [String: Any]
        case "check.connectivity":
            await manager.checkup.checkConnectivity(wifiName: wifi, tunnels: manager.tunnels)
            return plain(manager.checkup.connectivity)
        case "check.protection":
            await manager.checkup.checkProtection(wifiName: wifi, tunnels: manager.tunnels)
            return plain(manager.checkup.protection)
        case "check.publicip":
            await manager.checkup.checkPublicIP(address: try text(request, "address"))
            return plain(manager.checkup.publicIP as Any)
        case "doctor.scan":
            let armed = Set(manager.tunnels.filter { $0.isActive && $0.isKillSwitchEnabled }.map(\.id))
            await manager.networkDoctor.scan(tunnels: manager.tunnels, killSwitchArmed: armed)
            return plain(manager.networkDoctor.findings)
        default: throw DevError("Unknown command \(command)")
        }
    }

    private func machines(_ command: String, _ request: [String: Any]) async throws -> Any {
        let machines = try appManager().machines
        await machines.load()
        switch command {
        case "machines.load": break
        case "machines.check": await machines.checkHosts()
        case "machines.scan": await machines.scan()
        case "machines.wake": machines.wake(name: try text(request, "name"), mac: try text(request, "mac"))
        default: throw DevError("Unknown command \(command)")
        }
        return [
            "hosts": plain(machines.hosts), "status": plain(machines.status), "devices": plain(machines.devices),
            "macs": machines.macs, "message": machines.message ?? "",
        ] as [String: Any]
    }

    private func profile(_ command: String, _ request: [String: Any]) async throws -> Any {
        let profiles = try appManager().networkProfiles
        switch command {
        case "profile.list": break
        case "profile.add", "profile.public":
            var added = command == "profile.public" ? NetworkProfile.publicWiFi : NetworkProfile(name: try text(request, "name"))
            if let value = request["interface"] as? String {
                guard let kind = AutoConnectInterface(rawValue: value) else { throw DevError("Unknown interface \(value)") }
                added.match.interface = kind
            }
            if let value = request["dns"] as? String {
                guard let servers = NetworkProfile.parseDNSServers(value) else { throw DevError("Bad DNS servers") }
                added.dnsServers = servers
            }
            if let value = request["firewall"] as? Bool { added.enableFirewall = value }
            await profiles.save(profiles.profiles + [added])
        case "profile.remove":
            let name = try text(request, "name")
            await profiles.save(profiles.profiles.filter { $0.name != name })
        case "profile.encrypted":
            let transport: EncryptedDNSProfile.Transport = request["transport"] as? String == "TLS" ? .tls : .https
            guard let profile = EncryptedDNSProfile.preset(try text(request, "preset"), transport: transport) else {
                throw DevError("preset is cloudflare, quad9 or google")
            }
            try writeSecret(try profile.data(), to: try text(request, "path"))
        default: throw DevError("Unknown command \(command)")
        }
        return [
            "profiles": plain(profiles.profiles), "active": profiles.profiles.first { $0.id == profiles.activeProfileID }?.name ?? "",
            "ssid": profiles.currentSSID ?? "", "error": profiles.errorMessage ?? "",
        ] as [String: Any]
    }

    /// This Mac asking to join a server someone else manages.
    private func join(_ command: String, _ request: [String: Any]) async throws -> Any {
        switch command {
        case "join.request":
            if PendingJoinStore.current() == nil {
                let keys = DeviceKeys.generate()
                try PendingJoinStore.save(PendingJoinStore.Pending(
                    name: try text(request, "name"), publicKey: keys.publicKey, privateKey: keys.privateKey, created: Date()))
            }
        case "join.answer":
            let path = try text(request, "path")
            let answer = try String(contentsOfFile: path, encoding: .utf8)
            guard let code = JoinAnswerCode.parse(answer) else { throw DevError("This is not an answer link") }
            guard let pending = PendingJoinStore.load(publicKey: code.key) else { throw DevError("No request of this Mac matches the answer") }
            let network = try await ServerSetupModel.join(code, pending: pending, tunnels: try appManager()) {
                ServerSetupModel().addJoined($0)
            }
            try? FileManager.default.removeItem(atPath: path)
            return ["joined": network]
        case "join.cancel": PendingJoinStore.deleteAll()
        case "join.state": break
        default: throw DevError("Unknown command \(command)")
        }
        guard let pending = PendingJoinStore.current() else { return ["pending": false] }
        return [
            "pending": true, "name": pending.name,
            "link": JoinRequestCode(v: 1, name: pending.name, key: pending.publicKey).link,
            "fingerprint": KeyFingerprint.of(publicKey: pending.publicKey) ?? "",
        ] as [String: Any]
    }

    private func writeSecret(_ data: Data, to path: String) throws {
        guard FileManager.default.createFile(atPath: path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw DevError("Could not write \(path)")
        }
    }

    /// Any value as JSON. Fields named like a secret are left out.
    private func plain(_ value: Any, _ depth: Int = 0) -> Any {
        switch value {
        case let v as String: return v
        case let v as Bool: return v
        case let v as Int: return v
        case let v as Double: return v.isFinite ? v : 0
        case let v as Date: return ISO8601DateFormatter().string(from: v)
        case let v as UUID: return v.uuidString
        default: break
        }
        let mirror = Mirror(reflecting: value)
        guard depth < 6 else { return String(describing: type(of: value)) }
        let secret = { (label: String) in ["private", "secret", "password", "passphrase"].contains { label.lowercased().contains($0) } || label == "token" }
        switch mirror.displayStyle {
        case .optional: return mirror.children.first.map { plain($0.value, depth) } ?? NSNull()
        case .collection, .set: return mirror.children.map { plain($0.value, depth + 1) }
        case .dictionary:
            var out: [String: Any] = [:]
            for child in mirror.children {
                let pair = Array(Mirror(reflecting: child.value).children)
                if pair.count == 2 { out["\(pair[0].value)"] = plain(pair[1].value, depth + 1) }
            }
            return out
        case .struct, .class, .tuple:
            var out: [String: Any] = [:]
            for child in mirror.children {
                if let label = child.label, !secret(label) { out[label] = plain(child.value, depth + 1) }
            }
            return out.isEmpty ? String(describing: value) : out
        case .enum:
            guard let child = mirror.children.first else { return String(describing: value) }
            return [child.label ?? "value": plain(child.value, depth + 1)]
        default:
            if let number = value as? any BinaryInteger { return Int(truncatingIfNeeded: number) }
            return String(describing: value)
        }
    }

    private func status() throws -> [String: Any] {
        let manager = try appManager()
        let name = { (id: UUID) in manager.tunnels.first { $0.id == id }?.name ?? "?" }
        return [
            "error": manager.errorMessage ?? "",
            "helperRequiresApproval": manager.helperRequiresApproval,
            "initialized": manager.isInitialized,
            "image": ServerSetup.image,
            "version": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "",
            "warnings": manager.activeWarnings.map { String(describing: $0) },
            "tunnels": manager.tunnels.map { tunnel -> [String: Any] in
                [
                    "name": tunnel.name, "active": tunnel.isActive, "interface": tunnel.interfaceName ?? "",
                    "endpoint": tunnel.endpoint ?? "", "allowedIPs": tunnel.allowedIPs, "killSwitch": tunnel.killSwitchEnabled,
                    "rx": Int(clamping: tunnel.rxBytes), "tx": Int(clamping: tunnel.txBytes),
                    "handshake": tunnel.lastHandshake.map { ISO8601DateFormatter().string(from: $0) } ?? "",
                ]
            },
            "chains": manager.hopChains.map { ["hop": name($0.hopTunnelID), "exit": name($0.exitTunnelID)] },
        ]
    }
}
#endif
