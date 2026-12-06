import Foundation

@main
struct ServerSetupTests {
    static func check(_ condition: Bool, _ message: String) {
        if !condition { print("FAIL: \(message)"); exit(1) }
    }

    /// The app's restore script (root or sudo) with a fake docker: the whole kit reaches wtd on
    /// stdin, nothing of it is on a command line, and wtd is started again even if it refuses.
    static func checkImportKit(_ contents: RecoveryKitContents) {
        let fm = FileManager.default
        let stub = fm.temporaryDirectory.appendingPathComponent("wiretunnels-kit-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: stub) }
        do {
            for name in ["bin", "dir"] {
                try fm.createDirectory(at: stub.appendingPathComponent(name), withIntermediateDirectories: true)
            }
            let docker = stub.appendingPathComponent("bin/docker")
            try ("#!/bin/sh\necho \"$*\" >> \"$STUB/calls\"\n"
                 + "case \"$*\" in *'wtd import-kit '*) cat > \"$STUB/stdin\"; [ -f \"$STUB/refused\" ] && exit 1; echo restore=ok;; esac\nexit 0\n")
                .write(to: docker, atomically: true, encoding: .utf8)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: docker.path)
            let command = ServerSetup.importKitCommand(contents)
            let read = { (name: String) in (try? String(contentsOf: stub.appendingPathComponent(name), encoding: .utf8)) ?? "" }
            let run = { () throws -> (Int32, String) in
                let process = Process(), input = Pipe(), output = Pipe()
                process.executableURL = URL(fileURLWithPath: "/bin/sh")
                process.arguments = ["-c", command.script.replacingOccurrences(of: ServerSetup.quote(ServerSetup.directory), with: ServerSetup.quote(stub.appendingPathComponent("dir").path))]
                process.environment = ["PATH": stub.appendingPathComponent("bin").path + ":/usr/bin:/bin", "STUB": stub.path]
                process.standardInput = input
                process.standardOutput = output
                try process.run()
                input.fileHandleForWriting.write(Data((command.stdin ?? "").utf8))
                try input.fileHandleForWriting.close()
                let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                process.waitUntilExit()
                return (process.terminationStatus, text)
            }
            let (status, text) = try run()
            check(status == 0 && text.contains("restore=ok"), "the app's restore script runs: \(text)")
            check(read("stdin") == RecoveryKit.importInput(contents), "the whole kit reaches wtd on stdin")
            check(!read("calls").contains(contents.key) && !read("calls").contains(contents.backup), "no secret on a command line")
            check(read("calls").contains("compose stop wtd") && read("calls").hasSuffix("compose up -d wtd\n"), "wtd is stopped and started again")
            try fm.removeItem(at: stub.appendingPathComponent("calls"))
            try Data().write(to: stub.appendingPathComponent("refused"))
            let (failed, output) = try run()
            check(failed != 0 && !output.contains("restore=ok") && read("calls").hasSuffix("compose up -d wtd\n"), "a refused kit fails, and wtd is started again")
        } catch { check(false, "recovery kit restore: \(error)") }
    }

    /// The install steps up to .env run as root or with sudo: .env gets the verified reference, and
    /// nothing is written when the signature check fails.
    static func checkVerifiedEnv() {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("wiretunnels-env-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: dir) }
        let image = "ghcr.io/fmdigitech/wtd:0.1.0"
        let pinned = "ghcr.io/fmdigitech/wtd@sha256:" + String(repeating: "b", count: 64)
        let steps = ServerSetup.installCommands(plan: ServerPlan(endpointHost: "h"), image: image, updateScript: "", openFirewall: nil)
        guard let env = steps.first(where: { $0.helper?.first == "write-env" }) else { check(false, "an .env step"); return }
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
            for (verify, expected) in [("echo 'wtd-verify: no valid signature' >&2; exit 1", ""), ("echo \(pinned)", pinned)] {
                try? fm.removeItem(at: dir.appendingPathComponent(".env"))
                try "#!/bin/sh\n\(verify)\n".write(to: dir.appendingPathComponent("wtd-verify.sh"), atomically: true, encoding: .utf8)
                let process = Process(), input = Pipe()
                process.executableURL = URL(fileURLWithPath: "/bin/sh")
                process.arguments = ["-c", env.script.replacingOccurrences(of: ServerSetup.quote(ServerSetup.directory), with: ServerSetup.quote(dir.path))]
                process.standardInput = input
                process.standardError = Pipe()
                try process.run()
                input.fileHandleForWriting.write(Data((env.stdin ?? "").utf8))
                try input.fileHandleForWriting.close()
                process.waitUntilExit()
                let written = (try? String(contentsOf: dir.appendingPathComponent(".env"), encoding: .utf8)) ?? ""
                if expected.isEmpty {
                    check(process.terminationStatus != 0 && written.isEmpty, "no .env without a verified image: \(written)")
                } else {
                    check(process.terminationStatus == 0 && written == ServerSetup.envFile(ServerPlan(endpointHost: "h"), image: pinned),
                          ".env holds the verified reference: \(written)")
                }
            }
        } catch { check(false, "verified .env: \(error)") }
    }

    /// The app's update command (root or sudo) on an installation from before signature checks,
    /// with a fake docker: the scripts are written as they are, and an unsigned image changes nothing.
    static func checkUpdateCommand() {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("wiretunnels-update-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: dir) }
        let digest = "sha256:" + String(repeating: "c", count: 64)
        guard let command = ServerSetup.updateCommand(image: "ghcr.io/fmdigitech/wtd:0.2.0") else { check(false, "update command"); return }
        let read = { (name: String) in (try? String(contentsOf: dir.appendingPathComponent(name), encoding: .utf8)) ?? "" }
        do {
            try fm.createDirectory(at: dir.appendingPathComponent("bin"), withIntermediateDirectories: true)
            let docker = dir.appendingPathComponent("bin/docker")
            try "#!/bin/sh\ncase \"$1\" in pull) echo 'Digest: \(digest)';; run) echo 'no matching signatures' >&2; exit 1;; esac\n"
                .write(to: docker, atomically: true, encoding: .utf8)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: docker.path)
            try "services: {}\n".write(to: dir.appendingPathComponent("compose.yaml"), atomically: true, encoding: .utf8)
            try "WTD_IMAGE=old:1\n".write(to: dir.appendingPathComponent(".env"), atomically: true, encoding: .utf8)
            let process = Process(), output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/bin/sh")
            process.arguments = ["-c", command.script.replacingOccurrences(of: ServerSetup.quote(ServerSetup.directory), with: ServerSetup.quote(dir.path))]
            process.environment = ["PATH": dir.appendingPathComponent("bin").path + ":/usr/bin:/bin", "HOME": dir.path]
            process.standardOutput = output
            process.standardError = output
            try process.run()
            let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            check(read("wtd-verify.sh") == ServerSetup.verifyScript && read("wtd-update.sh") == ServerSetup.updateScript, "both scripts are written whole")
            check(process.terminationStatus == 1 && text.contains("wtd-verify: no valid signature") && read(".env") == "WTD_IMAGE=old:1\n",
                  "an unsigned image changes nothing: \(text)")
        } catch { check(false, "update command: \(error)") }
    }

    static func main() {
        // The app writes exactly the files tested with wtd (argument: the repository root).
        let root = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "."
        let compose = try? String(contentsOfFile: root + "/Server/deploy/compose.yaml", encoding: .utf8)
        let update = try? String(contentsOfFile: root + "/Server/deploy/wtd-update.sh", encoding: .utf8)
        check(compose == ServerSetup.composeYAML, "compose.yaml matches Server/deploy (run Scripts/generate_server_resources.sh)")
        check(update == ServerSetup.updateScript, "wtd-update.sh matches Server/deploy (run Scripts/generate_server_resources.sh)")
        let wtctl = try? String(contentsOfFile: root + "/Server/deploy/wtctl", encoding: .utf8)
        check(wtctl == ServerSetup.wtctlScript, "wtctl matches Server/deploy (run Scripts/generate_server_resources.sh)")
        let verify = try? String(contentsOfFile: root + "/Server/deploy/wtd-verify.sh", encoding: .utf8)
        check(verify == ServerSetup.verifyScript, "wtd-verify.sh matches Server/deploy (run Scripts/generate_server_resources.sh)")

        // What each access may do to a device (wtd enforces the same).
        func device(_ extra: String, state: String = "active") -> WTDStatus.Peer {
            try! JSONDecoder().decode(WTDStatus.Peer.self, from: Data("{\"id\":\"p\",\"name\":\"n\",\"address\":\"a\",\"state\":\"\(state)\"\(extra)}".utf8))
        }
        let others = device(",\"owner_device\":false,\"suspended_by_owner\":false")
        let owners = device(",\"owner_device\":true,\"suspended_by_owner\":false")
        let held = device(",\"owner_device\":false,\"suspended_by_owner\":true", state: "suspended")
        let admin = { DeviceRights($0, owner: false, member: false, mine: "me") }
        check(admin(others).suspendOrResume && !admin(others).revoke, "an administrator suspends, never revokes")
        check(!admin(owners).any, "an administrator does not touch the owner's devices")
        check(!admin(held).any, "an administrator does not lift the owner's suspension")
        check(DeviceRights(owners, owner: true, member: false, mine: "").revoke && DeviceRights(held, owner: true, member: false, mine: "").suspendOrResume, "an owner does everything")
        check(DeviceRights(others, owner: false, member: true, mine: "me").revoke, "a person revokes its own device")
        check(!DeviceRights(held, owner: false, member: true, mine: "me").any, "a person does not lift the owner's suspension, nor revoke the device to add it again")
        let anothers = device(",\"managed_by\":\"them\""), own = device(",\"managed_by\":\"me\"")
        check(!admin(anothers).any && admin(own).suspendOrResume, "an administrator touches its own devices, not another's")
        check(DeviceRights(anothers, owner: true, member: false, mine: "").suspendOrResume, "the owner reaches every administrator's devices")
        check(device("").ownerDevice == nil, "an older wtd still reads")

        // Targets and plans.
        check(ServerTarget(host: "vpn.example.org", user: "root").problem == nil, "a host name and root")
        check(ServerTarget(host: "10.0.0.35", port: 2222, user: "alma").problem == nil, "an IP and a port")
        for bad in ["", "ssh://host", "host:22", "-host", "host name", "a;rm -rf /", "$(id)", "h\u{00e9}st"] {
            check(ServerTarget(host: bad, user: "root").problem != nil, "host \(bad) refused")
        }
        for bad in ["", "1root", "ro ot", "root;", "r$oot", String(repeating: "a", count: 33)] {
            check(ServerTarget(host: "h", user: bad).problem != nil, "user \(bad) refused")
        }
        var plan = ServerPlan(endpointHost: "vpn.example.org")
        plan.deviceName = "Francesco's MacBook"
        check(plan.problem == nil, "default plan is valid: \(plan.problem ?? "")")
        check(plan.udpPorts == "51820-51829", "port range")
        let badPlans: [(String, (inout ServerPlan) -> Void)] = [
            ("public range", { $0.subnet = "8.8.0.0/24" }),
            ("host bits", { $0.subnet = "10.66.0.1/24" }),
            ("too wide", { $0.subnet = "10.0.0.0/8" }),
            ("low port", { $0.listenPort = 80 }),
            ("name with quote and semicolon", { $0.networkName = "a;b" }),
            ("no endpoint", { $0.endpointHost = "" }),
            ("bad dns", { $0.dns = ["1.1.1"] }),
            ("home overlaps VPN", { $0.access = ServerAccess(homeNetwork: true, homePrefixes: ["10.66.0.0/16"]) }),
            ("home without prefix", { $0.access = ServerAccess(homeNetwork: true) }),
        ]
        for (name, change) in badPlans {
            var p = plan
            change(&p)
            check(p.problem != nil, "plan refused: \(name)")
        }
        let access = ServerAccess(internet: true, homeNetwork: true, homePrefixes: ["192.168.1.0/24"], peerToPeer: false).json
        check(access["internet"] as? Bool == true && access["lan"] as? Bool == true && (access["lan_prefixes"] as? [String]) == ["192.168.1.0/24"],
              "access body for wtd")
        check(ServerAccess(homeNetwork: false, homePrefixes: ["192.168.1.0/24"]).json["lan_prefixes"] as? [String] == [],
              "prefixes are not sent when the home network is off")

        // What the server said.
        let output = """
        os=Linux
        arch=x86_64
        distro=AlmaLinux 9.7 (Moss Jungle Cat)
        uid=1000
        sudo=passwordless
        docker=installed
        docker_sudo=ok
        compose=2.39.4
        tun=yes
        udp_listen=53,51823,68,
        firewall=firewalld
        lan=10.0.0.35/24
        end=ok
        """
        let probe = ServerProbe.parse(output)
        check(probe.complete && probe.sudo == "passwordless" && probe.docker && probe.dockerViaSudo && probe.compose == "2.39.4" && probe.tun,
              "probe fields")
        check(probe.udpListening == [53, 51823, 68], "listening ports")
        check(probe.lanPrefix == "10.0.0.0/24", "LAN prefix from 10.0.0.35/24: \(probe.lanPrefix ?? "nil")")
        let checks = probe.checks(plan: plan)
        let byID = Dictionary(uniqueKeysWithValues: checks.map { ($0.id, $0) })
        check(byID["system"]?.level == .ok && byID["docker"]?.level == .ok && byID["compose"]?.level == .ok, "good checks")
        check(byID["port"]?.level == .blocker && byID["port"]?.detail.contains("51823") == true, "busy port in the range")
        check(byID["firewall"]?.level == .warn && byID["firewall"]?.fix == .openFirewall("firewalld"), "firewall fix offered")
        var moved = plan
        moved.listenPort = 51830
        check(probe.checks(plan: moved).first { $0.id == "port" }?.level == .ok, "another port is free")
        check(ServerProbe.parse("os=Linux\n").checks(plan: plan).first?.level == .blocker, "an interrupted probe blocks")
        let noDocker = ServerProbe.parse("os=Linux\narch=aarch64\nsudo=root\ndocker=missing\ntun=no\ninstalled=yes\nend=ok\n")
        let c2 = Dictionary(uniqueKeysWithValues: noDocker.checks(plan: plan).map { ($0.id, $0.level) })
        check(c2["system"] == .ok && c2["docker"] == .blocker && c2["tun"] == .blocker && c2["installed"] == .blocker && c2["compose"] == nil,
              "missing docker, tun and an existing install block")
        check(ServerProbe.parse("lan=203.0.113.7/24\n").lanPrefix == nil, "a public LAN address is not offered as home network")

        // Commands.
        check(ServerSetup.quote("it's") == "'it'\\''s'", "sh quoting")
        let cmd = RemoteCommand(summary: "x", script: "echo hi", stdin: "data")
        check(cmd.wrapped(.root) == ("sh -c 'echo hi'", "data"), "root")
        check(cmd.wrapped(.passwordless).command == "sudo -n sh -c 'echo hi'", "passwordless sudo")
        let withPassword = cmd.wrapped(.password("s3cret"))
        check(withPassword.command == "sudo -k -S -p '' sh -c 'echo hi'" && withPassword.stdin == "s3cret\ndata",
              "password on the first stdin line, and sudo always reads it (-k)")
        check(!withPassword.command.contains("s3cret"), "the password never appears in the command")
        let install = ServerSetup.installCommands(plan: plan, image: "ghcr.io/fmdigitech/wtd:0.1.0", updateScript: "#!/bin/sh\n", openFirewall: "firewalld")
        check(install.count == 8 && install[3].stdin == ServerSetup.verifyScript && install[4].stdin?.contains("WTD_IMAGE=ghcr.io/fmdigitech/wtd:0.1.0") == true
              && install[4].stdin?.contains("WTD_UDP_PORTS=51820-51829") == true, "install commands: the verifier comes before .env")
        checkVerifiedEnv()
        let unsigned = "wtd-verify: no valid signature for ghcr.io/fmdigitech/wtd@sha256:0, so it was not installed: no matching signatures"
        check(ServerSetup.explain(command: "Check wtd's signature and write .env", output: unsigned, image: "x")?
                .localizedDescription.contains("no valid signature") == true, "an unsigned image is explained")
        let pull = "wtd-verify: cannot pull ghcr.io/fmdigitech/wtd:0.1.0: Error response from daemon: denied"
        check(ServerSetup.explain(command: "Check wtd's signature and write .env", output: pull, image: "ghcr.io/fmdigitech/wtd:0.1.0")?
                .localizedDescription.contains("does not exist or is private") == true, "a missing image is explained at the verify step too")
        check(install[5].script == "firewall-cmd --permanent --add-port=51820-51829/udp && firewall-cmd --reload", "firewall command")
        let api = ServerSetup.apiCommand("POST", "/v1/networks", body: ["name": "Home"])
        check(api.script.hasSuffix("wtd api -config /etc/wtd/wtd.json POST '/v1/networks'") && api.stdin == #"{"name":"Home"}"#, "api command")
        check(ServerSetup.isImage("ghcr.io/fmdigitech/wtd@sha256:64fa6b7d") && !ServerSetup.isImage("img; rm -rf /"), "image refs")

        // The Mac's configuration.
        let cfg = WTDClientConfig(address: "10.66.0.2/32", dns: ["1.1.1.1"], serverPublicKey: "SERVERKEY=",
                                  endpoint: "vpn.example.org:51820", allowedIPs: ["10.66.0.0/24", "192.168.1.0/24"], persistentKeepalive: 25)
        let conf = cfg.wgQuick(privateKey: "PRIVATE=")
        check(conf.contains("[Interface]\nPrivateKey = PRIVATE=\nAddress = 10.66.0.2/32\nDNS = 1.1.1.1\n") &&
              conf.contains("AllowedIPs = 10.66.0.0/24, 192.168.1.0/24\nPersistentKeepalive = 25"), "wg-quick config:\n\(conf)")
        let peerJSON = #"{"peer":{"id":"p1","address":"10.66.0.2"},"client_config":{"address":"10.66.0.2/32","dns":[],"server_public_key":"K=","endpoint":"h:51820","allowed_ips":["10.66.0.0/24"],"persistent_keepalive":25},"applied":true}"#
        check((try? WTDResponse.decode(WTDResponse.PeerBody.self, peerJSON))?.clientConfig.endpoint == "h:51820", "peer answer")
        do {
            _ = try WTDResponse.decode(WTDResponse.NetworkBody.self, #"{"error":"a network named \"Home\" already exists"}"#)
            check(false, "an error answer must throw")
        } catch {
            check(error.localizedDescription == #"a network named "Home" already exists"#, "wtd's message is shown as is")
        }
        // Plain explanations for common failures.
        let denied = "wtd Error Head \"https://ghcr.io/v2/fmdigitech/wtd/manifests/0.1.0\": denied"
        check(ServerSetup.explain(command: "Download wtd (x)", output: denied, image: "ghcr.io/fmdigitech/wtd:0.1.0")?
                .localizedDescription.contains("does not exist or is private") == true, "a missing or private image is explained")
        check(ServerSetup.explain(command: "Start wtd", output: "Bind for 0.0.0.0:51820 failed: port is already allocated", image: "x")?
                .localizedDescription.contains("already used") == true, "a busy port is explained")
        check(ServerSetup.explain(command: "Start wtd", output: "something else", image: "x") == nil, "other errors keep their text")

        // Choices that would stop this Mac's tunnel from reaching the server.
        check(ServerSetup.routeInterface("   route to: 10.0.0.35\n  gateway: 10.8.0.1\n  interface: utun4\n      flags: <UP>") == "utun4", "route -n get interface")
        check(ServerSetup.routeInterface("route: writing to routing socket: not in table") == nil, "no route, no interface")
        check(IPv4Prefix("10.0.0.0/24")!.contains(host: "10.0.0.35") && !IPv4Prefix("10.0.0.0/24")!.contains(host: "10.0.1.35"), "prefix contains host")
        var viaVPN = ServerPlan(endpointHost: "10.0.0.35")
        let otherVPN = EndpointRoute(address: "10.0.0.35", interfaceName: "utun4")
        let lan = EndpointRoute(address: "10.0.0.35", interfaceName: "en0")
        check(viaVPN.routeWarnings(otherVPN).isEmpty && viaVPN.routeWarnings(nil).isEmpty, "VPN range only: nothing to warn about")
        viaVPN.access.internet = true
        check(viaVPN.routeWarnings(otherVPN).count == 1 && viaVPN.routeWarnings(lan).isEmpty, "internet through the server warns only when the server is behind another VPN")
        viaVPN.access.internet = false
        viaVPN.access.homeNetwork = true
        viaVPN.access.homePrefixes = ["10.0.0.0/24"]
        check(viaVPN.routeWarnings(lan).first?.contains("into itself") == true, "a home network containing the endpoint warns")
        viaVPN.access.homePrefixes = ["192.168.1.0/24"]
        check(viaVPN.routeWarnings(lan).isEmpty, "a home network without the endpoint is fine")
        check(ServerGuide.reachFromOutside.url.absoluteString == "https://fmdigitech.com/en/wiretunnels/guides#reach-from-outside", "guide link")

        // A previous installation (seen without sudo) is offered for removal; its ports are not a separate blocker.
        check(ServerSetup.probeScript.contains("[ -d /opt/wiretunnels-server ]"), "existing install is detected without reading root-only files")
        let leftover = ServerProbe.parse("os=Linux\narch=x86_64\nsudo=passwordless\ndocker=installed\ncompose=2.39.4\ntun=yes\nudp_listen=323,51820,51821,\ninstalled=yes\nend=ok\n")
            .checks(plan: ServerPlan(endpointHost: "10.0.0.35"))
        check(leftover.first { $0.id == "installed" }?.fix == .removeExisting, "existing install offers removal")
        check(leftover.first { $0.id == "port" }?.level == .warn, "its ports are a warning, not a second blocker")
        let busyOnly = ServerProbe.parse("os=Linux\narch=x86_64\nudp_listen=51820,\nend=ok\n").checks(plan: ServerPlan(endpointHost: "h"))
        check(busyOnly.first { $0.id == "port" }?.level == .blocker, "ports busy for another reason stay a blocker")

        // Adding a server that is already installed: its network becomes this Mac's plan.
        let networksJSON = #"{"networks":[{"id":"n1","name":"Home","subnet":"10.66.0.0/24","server_address":"10.66.0.1","listen_port":51820,"endpoint_host":"10.0.0.35","dns":["1.1.1.1"],"interface":"wtd0","server_public_key":"S=","quarantine_hours":24,"access":{"internet":false,"lan":true,"lan_prefixes":["10.0.0.0/24"],"lan_routed":false,"peer_to_peer":true},"state":"active","created_at":"2026-11-30T08:00:04.1Z","updated_at":"2026-11-30T08:00:04Z"}]}"#
        let joined = try? WTDResponse.decode(WTDResponse.NetworksBody.self, networksJSON)
        let joinPlan = joined?.networks.first?.plan(deviceName: "Friend's Mac")
        check(joinPlan?.networkName == "Home" && joinPlan?.endpointHost == "10.0.0.35" && joinPlan?.listenPort == 51820
              && joinPlan?.access.homePrefixes == ["10.0.0.0/24"] && joinPlan?.access.peerToPeer == true && joinPlan?.dns == ["1.1.1.1"]
              && joinPlan?.deviceName == "Friend's Mac" && joinPlan?.problem == nil, "an existing network becomes the plan: \(joinPlan?.problem ?? "")")
        check(joined?.networks.first?.network.serverAddress == "10.66.0.1", "network for the device")
        check(ServerSetup.currentImageCommand.script.contains("WTD_IMAGE=") && ServerSetup.currentImageCommand.needsRoot, "installed image is read as root")

        // Machine, kernel and Docker: installed for the user on the systems install-docker.sh supports.
        let installDocker = try? String(contentsOfFile: root + "/Server/deploy/install-docker.sh", encoding: .utf8)
        check(installDocker == ServerSetup.installDockerScript, "install-docker.sh matches Server/deploy (run Scripts/generate_server_resources.sh)")
        check(ServerSetup.installDockerScript.contains("9DC858229FC7DD38854AE2D88D81803C0EBFCD88")
              && ServerSetup.installDockerScript.contains("060A61C51B558A7F742B77AAC52FEB6B621E9F35")
              && !ServerSetup.installDockerScript.contains("| sh") && !ServerSetup.installDockerScript.contains("get.docker.com"),
              "Docker's keys are checked by fingerprint and nothing is piped into a shell")
        let missingDocker = { (distro: String, version: String, virt: String, kernel: String) in
            ServerProbe.parse("os=Linux\narch=x86_64\nsudo=root\ndocker=missing\ntun=yes\nkernel=\(kernel)\ndistro_id=\(distro)\ndistro_version=\(version)\nvirt=\(virt)\nend=ok\n")
                .checks(plan: ServerPlan(endpointHost: "h"))
        }
        let alma = missingDocker("almalinux", "9.7", "kvm", "5.14.0-611.el9.x86_64")
        check(alma.first { $0.id == "docker" }?.fix == .installDocker, "AlmaLinux 9 without Docker: install offered")
        check(alma.first { $0.id == "machine" }?.detail == "Virtual machine (kvm), kernel 5.14.0-611.el9.x86_64"
              && alma.first { $0.id == "machine" }?.level == .ok, "machine row: \(alma.first { $0.id == "machine" }?.detail ?? "")")
        check(missingDocker("ubuntu", "24.04", "none", "6.8.0").first { $0.id == "docker" }?.fix == .installDocker, "Ubuntu 24.04: install offered")
        check(missingDocker("debian", "10", "kvm", "4.19.0").first { $0.id == "docker" }?.fix == nil, "Debian 10 is too old for the install")
        check(missingDocker("alpine", "3.20.3", "kvm", "6.6.0").first { $0.id == "docker" }?.fix == nil, "Alpine: not installed automatically")
        check(missingDocker("debian", "12", "openvz", "2.6.32-042stab").first { $0.id == "machine" }?.level == .blocker, "OpenVZ is a blocker")
        check(missingDocker("debian", "12", "lxc", "6.1.0").first { $0.id == "machine" }?.level == .warn, "LXC is a warning")
        check(missingDocker("debian", "12", "kvm", "3.2.0").first { $0.id == "machine" }?.level == .blocker, "a kernel before 3.10 is a blocker")
        check(ServerSetup.installDockerCommand.helper == ["install-docker"] && ServerSetup.installDockerCommand.needsRoot, "Docker installs through wtctl too")
        check(ServerSetup.explainDockerInstall(status: 4, output: "x").contains("fingerprint"), "a wrong key is explained")
        check(ServerSetup.wtctlScript.contains("install-docker) exec sh \"$LIB/install-docker.sh\""), "wtctl runs the root-owned installer")

        // Monitoring: real output of hostStatsScript (AlmaLinux 9 container) and of docker stats/inspect.
        let host = HostStats.parse("os=AlmaLinux 9.9 (Chartreuse Bobcat)\nkernel=7.0.14-linuxkit\nuptime=93784.37\nload=0.10 0.05 0.00\ncpus=24\nmem_total=8122948\nmem_available=7420280\ndisk_total=960101408\ndisk_used=5494448\ncpu_busy=7\nend=ok\n")
        check(host?.os == "AlmaLinux 9.9 (Chartreuse Bobcat)" && host?.cpus == 24 && host?.cpuBusy == 7 && host?.load == [0.10, 0.05, 0.00]
              && host?.memUsedPercent == 8 && host?.diskUsedPercent == 0, "host stats")
        check(HostStats.parse("os=Debian\nkernel=6\n") == nil, "an interrupted host read is not shown as data")
        check(uptimeText(93784) == "1 d 2 h" && uptimeText(7500) == "2 h 5 min" && uptimeText(59) == "0 min", "uptime text")
        let cstats = ContainerStats.parse("stats=0.35%|2.625MiB / 7.747GiB|0.03%|1.17kB / 126B\nstarted=2026-11-30T10:02:17.278256617Z|2\n")
        check(cstats?.cpuPercent == 0.35 && cstats?.memory == "2.625MiB / 7.747GiB" && cstats?.memPercent == 0.03
              && cstats?.network == "1.17kB / 126B" && cstats?.restarts == 2 && cstats?.startedAt != nil, "container stats")
        check(ServerSetup.containerStatsCommand.helper == ["stats"] && ServerSetup.wtctlScript.contains("\nstats)\n"), "container stats through wtctl")
        check(ServerSetup.wtctlScript.contains("\nstats)\n"), "wtctl has stats")
        check(DiagnosisStep.all.map(\.id) == ["ssh", "container", "port", "route", "tunnel", "api", "handshake"], "diagnosis order")

        // T7: a device's private key leaves this Mac only as a QR shown once or a file the user saves.
        let addView = (try? String(contentsOfFile: root + "/WireTunnels/Views/Dashboard/ServerAddDeviceView.swift", encoding: .utf8)) ?? ""
        let cardService = (try? String(contentsOfFile: root + "/WireTunnels/Services/ServerCardService.swift", encoding: .utf8)) ?? ""
        check(!addView.isEmpty && !cardService.isEmpty, "T7 sources found")
        check(!addView.contains("NSPasteboard") && !addView.contains("UIPasteboard") && !addView.contains("copyToPasteboard"), "T7: never on the pasteboard")
        check(!addView.contains("LogService") && !addView.contains("log.") && !addView.contains("print("), "T7: the view never logs")
        let keyLogs = (addView + cardService).split(separator: "\n").filter { $0.contains("log.") && ($0.contains("privateKey") || $0.contains("config")) }
        check(keyLogs.isEmpty, "T7: no log line mentions the key or the configuration: \(keyLogs)")
        check(addView.contains(".deviceOwnerAuthentication") && addView.contains("guard await confirmOwner()"), "T7: Touch ID or the Mac's password first")
        check(addView.contains("sharingType = active ? .none"), "T7: hidden from screenshots and screen sharing")
        check(addView.contains(".onDisappear { config = nil }") && !addView.contains("UserDefaults") && !addView.contains("Keychain"), "T7: shown once, never stored")
        check(addView.contains("posixPermissions: 0o600"), "T7: the .conf is readable only by the user")
        check(cardService.contains("\"public_key\": keys.publicKey") && !cardService.contains("\"private_key\""), "T7: wtd receives only the public key")
        let phoneKeys = DeviceKeys.generate()
        let phoneConfig = WTDClientConfig(address: "10.66.0.5/32", dns: [], serverPublicKey: "S=", endpoint: "h:51820", allowedIPs: ["10.66.0.0/24"], persistentKeepalive: 25)
            .wgQuick(privateKey: phoneKeys.privateKey)
        check(phoneConfig.components(separatedBy: phoneKeys.privateKey).count == 2 && !phoneConfig.contains(phoneKeys.publicKey), "T7: one private key, its own")

        // Changing what devices reach: this Mac's file keeps its key, takes the new routes.
        let macFile = "[Interface]\nPrivateKey = MACKEY=\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = S=\nEndpoint = 10.0.0.35:51820\nAllowedIPs = 10.66.0.0/24\nPersistentKeepalive = 25\n"
        let toInternet = WTDClientConfig(address: "10.66.0.2/32", dns: ["1.1.1.1"], serverPublicKey: "S=", endpoint: "10.0.0.35:51820",
                                         allowedIPs: ["0.0.0.0/0", "::/0"], persistentKeepalive: 25)
        let rewritten = ClientConfigUpdate.apply(toInternet, to: macFile)
        check(rewritten.contains("PrivateKey = MACKEY=") && rewritten.contains("AllowedIPs = 0.0.0.0/0, ::/0")
              && rewritten.contains("Address = 10.66.0.2/32\nDNS = 1.1.1.1\n\n[Peer]") && !rewritten.contains("AllowedIPs = 10.66.0.0/24"),
              "this Mac's configuration rewritten:\n\(rewritten)")
        let back = ClientConfigUpdate.apply(WTDClientConfig(address: "10.66.0.2/32", dns: [], serverPublicKey: "S=", endpoint: "10.0.0.35:51820",
                                                            allowedIPs: ["10.66.0.0/24"], persistentKeepalive: 25), to: rewritten)
        check(!back.contains("DNS =") && back.contains("AllowedIPs = 10.66.0.0/24") && back.contains("PrivateKey = MACKEY="), "and back again")
        // Changing the WireGuard port: this Mac's Endpoint keeps its host, takes the new port.
        let portMoved = ClientConfigUpdate.withPort(40000, in: macFile)
        check(portMoved.contains("Endpoint = 10.0.0.35:40000") && !portMoved.contains(":51820") && portMoved.contains("PrivateKey = MACKEY="),
              "this Mac's endpoint moved:\n\(portMoved)")
        check(ClientConfigUpdate.withPort(40000, in: "[Peer]\nEndpoint = [2001:db8::1]:51820\n").contains("Endpoint = [2001:db8::1]:40000"), "an IPv6 endpoint")
        check(ServerSetup.portProblem(40000, current: 51820, others: []) == nil, "a free port")
        check(ServerSetup.portProblem(51820, current: 51820, others: []) != nil, "the same port")
        check(ServerSetup.portProblem(80, current: 51820, others: []) != nil, "a system port")
        check(ServerSetup.portProblem(65530, current: 51820, others: []) != nil, "no room for ten ports")
        check(ServerSetup.portProblem(40000, current: 51820, others: [40003]) == nil, "another network inside the new range")
        check(ServerSetup.portProblem(40000, current: 51820, others: [51821]) != nil, "another network left outside the range")
        check(ServerSetup.portProblem(40000, current: 51820, others: [40000]) != nil, "another network's port")
        let move = ServerSetup.portChangeCommands(image: "ghcr.io/fmdigitech/wtd:0.1.0", from: 51820, to: 40000, firewall: "ufw")
        check(move.map { $0.helper ?? [] } == [["write-env", "ghcr.io/fmdigitech/wtd:0.1.0", "40000"], ["firewall-open", "40000"], ["up"], ["firewall-close", "51820"]],
              "port change: env, open new, recreate, close old")
        check(move[0].stdin?.contains("WTD_UDP_PORTS=40000-40009") == true, "the new range in .env")
        check(ServerSetup.portChangeCommands(image: "i", from: 51820, to: 40000, firewall: nil).count == 2, "no firewall: env and recreate only")
        var newAccess = ServerAccess()
        check(!ClientConfigUpdate.needsNewConfigs(old: ServerAccess(), new: { newAccess.peerToPeer = true; return newAccess }()), "devices seeing each other needs no new configs")
        newAccess.internet = true
        check(ClientConfigUpdate.needsNewConfigs(old: ServerAccess(), new: newAccess), "internet needs new configs")

        // Access requests: the fingerprint matches wtd's reference vectors (internal/fingerprint).
        check(KeyFingerprint.of(publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") == "SN5Q-PKDA-E96H", "fingerprint vector 1")
        check(KeyFingerprint.of(publicKey: "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=") == "SDPA-8WBE-9PG3", "fingerprint vector 2 (RFC 7748)")
        check(KeyFingerprint.of(publicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=") == "DQAE-Q12E-HWWS", "fingerprint vector 3")
        check(KeyFingerprint.of(publicKey: "short") == nil, "not a key, no fingerprint")
        let joinKeys = DeviceKeys.generate()
        let request = JoinRequestCode(v: 1, name: "Anna's Mac", key: joinKeys.publicKey)
        check(JoinRequestCode.parse(request.text) == request && !request.text.contains(joinKeys.privateKey)
              && !(String(data: Data(base64Encoded: String(request.text.dropFirst(JoinRequestCode.prefix.count))) ?? Data(), encoding: .utf8) ?? "").contains(joinKeys.privateKey),
              "a request code carries the name and the public key only")
        check(JoinRequestCode.parse("wiretunnels-join:bm90IGpzb24=") == nil && JoinRequestCode.parse("hello") == nil, "other text is not a request code")
        let answer = JoinAnswerCode(network: "Home", key: joinKeys.publicKey,
                                    config: WTDClientConfig(address: "10.66.0.7/32", dns: [], serverPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", endpoint: "h:51820",
                                                            allowedIPs: ["10.66.0.0/24"], persistentKeepalive: 25))
        let parsedAnswer = JoinAnswerCode.parse(answer.text)
        check(parsedAnswer == answer && parsedAnswer?.clientConfig.wgQuick(privateKey: joinKeys.privateKey).contains("PrivateKey = \(joinKeys.privateKey)") == true,
              "the answer code becomes a configuration with the joining Mac's own key")
        // What an answer may write into the configuration: nothing that adds a line or a section,
        // and a token goes only to a private address.
        let good = WTDClientConfig(address: "10.66.0.7/32", dns: ["10.66.0.1"], serverPublicKey: joinKeys.publicKey, endpoint: "vpn.example.org:51820",
                                   allowedIPs: ["0.0.0.0/0", "::/0"], persistentKeepalive: 25)
        func changed(address: String? = nil, dns: [String]? = nil, key: String? = nil, endpoint: String? = nil,
                     allowed: [String]? = nil, keepalive: Int? = nil) -> WTDClientConfig {
            WTDClientConfig(address: address ?? good.address, dns: dns ?? good.dns, serverPublicKey: key ?? good.serverPublicKey,
                            endpoint: endpoint ?? good.endpoint, allowedIPs: allowed ?? good.allowedIPs, persistentKeepalive: keepalive ?? 25)
        }
        check(good.isWellFormed && changed(endpoint: "[2001:db8::1]:51820").isWellFormed && changed(endpoint: "203.0.113.7:1").isWellFormed, "ordinary configurations")
        let peer = "\n[Peer]\nPublicKey = \(joinKeys.publicKey)\nEndpoint = 192.0.2.9:51820\nAllowedIPs = 0.0.0.0/0"
        let bad = [changed(address: "10.66.0.7/32" + peer), changed(address: "10.66.0.7"), changed(address: ""),
                   changed(dns: ["10.66.0.1" + peer]), changed(dns: ["not an address"]), changed(key: "S="), changed(key: joinKeys.publicKey + "\n"),
                   changed(endpoint: "vpn.example.org:51820" + peer), changed(endpoint: "vpn.example.org"), changed(endpoint: "vpn.example.org:0"),
                   changed(endpoint: "a b:51820"), changed(allowed: ["10.66.0.0/24" + peer]), changed(allowed: ["10.66.0.0/33"]),
                   changed(allowed: ["10.66.0.0/24, 0.0.0.0/0"]), changed(allowed: []), changed(allowed: ["::/129"]),
                   changed(keepalive: -1), changed(keepalive: 70000)]
        for (index, config) in bad.enumerated() {
            check(!config.isWellFormed, "bad configuration \(index)")
            check(JoinAnswerCode.parse(JoinAnswerCode(network: "Home", key: joinKeys.publicKey, config: config).text) == nil, "bad answer \(index) is refused")
        }
        let memberAt = { (address: String) in
            JoinAnswerCode.parse(JoinAnswerCode(network: "Home", key: joinKeys.publicKey, config: good,
                member: .init(person: "A", token: "t", tokenID: "t1", networkID: "n", serverAddress: address, peerID: "p")).text)
        }
        check(memberAt("10.66.0.1") != nil && memberAt("203.0.113.7") == nil && memberAt("evil.example.org") == nil,
              "a person's token goes only to a private address")
        check(JoinAnswerCode(network: "Home", key: joinKeys.publicKey, config: good).routeSummary == "All traffic goes through it · DNS 10.66.0.1"
              && JoinAnswerCode(network: "Home", key: joinKeys.publicKey, config: changed(dns: [], allowed: ["10.66.0.0/24", "192.168.1.0/24"])).routeSummary
                == "Routes 10.66.0.0/24, 192.168.1.0/24 through it", "the sheet says what is routed before Connect")

        // T8: a confirm for a person returns the member access; the answer code carries it.
        let confirmJSON = #"{"access_request":{},"peer":{"id":"p9","address":"10.66.0.9"},"client_config":{"address":"10.66.0.9/32","dns":[],"server_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","endpoint":"h:51820","allowed_ips":["10.66.0.0/24"],"persistent_keepalive":25},"member":{"person":{"id":"u1","name":"Anna","state":"active","created_by":"x","created_at":"2026-11-30T08:00:00Z"},"token":{"id":"t9","name":"Anna on Mac","owner":false,"grants":{"n":"member"},"created_by":"x","created_at":"2026-11-30T08:00:00Z","expires_at":"2027-11-30T08:00:00Z","person_id":"u1","peer_id":"p9"},"secret":"wtd_secret"},"applied":true,"apply_error":""}"#
        let confirmed = try? WTDStatus.decoder().decode(WTDConfirmBody.self, from: Data(confirmJSON.utf8))
        check(confirmed?.member?.person.name == "Anna" && confirmed?.member?.secret == "wtd_secret" && confirmed?.peer.id == "p9", "confirm answer with a member")
        let memberAnswer = JoinAnswerCode(network: "Home", key: joinKeys.publicKey, config: confirmed!.clientConfig,
                                          member: .init(person: "Anna", token: "wtd_secret", tokenID: "t9", networkID: "n", serverAddress: "10.66.0.1", peerID: "p9"))
        check(JoinAnswerCode.parse(memberAnswer.text)?.member?.peerID == "p9" && JoinAnswerCode.parse(answer.text)?.member == nil, "member access travels in the answer code")
        var memberRecord = ServerRecord(target: ServerTarget(host: "h", user: ""), plan: ServerPlan(endpointHost: "h"), networkID: "n", serverAddress: "10.66.0.1",
                                        peerID: "p9", tunnelName: "Home", tokenID: "t9", image: "", firewallOpened: nil)
        check(!memberRecord.isMember, "an administrator's server")
        memberRecord.memberOf = "Anna"
        check(memberRecord.isMember, "a person's server")

        // One request, one link: sorted keys, whatever the launch.
        let written = String(data: Data(base64Encoded: String(request.text.dropFirst(JoinRequestCode.prefix.count))) ?? Data(), encoding: .utf8) ?? ""
        check(written.hasPrefix("{\"key\":") && written.range(of: "\"name\"")!.lowerBound < written.range(of: "\"v\"")!.lowerBound,
              "a request is always written the same way")
        // A code in the wrong field says where it goes.
        check(CodeHint.requestField("") == nil && CodeHint.requestField(request.link) == nil && CodeHint.answerField(answer.link, ownKey: nil) == nil, "the right code, no hint")
        check(CodeHint.requestField(answer.link)?.contains("answer link") == true, "an answer in the administrator's field")
        check(CodeHint.answerField(request.link, ownKey: joinKeys.publicKey)?.contains("your own request") == true
              && CodeHint.answerField(request.link, ownKey: nil)?.contains("Let someone in") == true, "a request in the joining Mac's field")
        check(CodeHint.requestField("hello") != nil && CodeHint.answerField("hello", ownKey: nil) != nil, "other text in either field")

        // Another administrator: the confirm answer's token travels like a member's, marked.
        let adminJSON = #"{"peer":{"id":"p7"},"client_config":{"address":"10.66.0.7/32","dns":[],"server_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","endpoint":"h:51820","allowed_ips":["10.66.0.0/24"],"persistent_keepalive":25},"admin":{"token":{"id":"t7","name":"Marco","owner":false,"grants":{"n":"admin"},"peer_id":"p7"},"secret":"wtd_admin"}}"#
        let invited = try? WTDStatus.decoder().decode(WTDConfirmBody.self, from: Data(adminJSON.utf8))
        check(invited?.admin?.secret == "wtd_admin" && invited?.member == nil, "confirm answer with an administrator")
        let adminAnswer = JoinAnswerCode(network: "Home", key: joinKeys.publicKey, config: invited!.clientConfig,
                                         member: .init(person: "Marco", token: "wtd_admin", tokenID: "t7", networkID: "n", serverAddress: "10.66.0.1", peerID: "p7", administrator: true))
        check(JoinAnswerCode.parse(adminAnswer.link)?.member?.administrator == true && JoinAnswerCode.parse(adminAnswer.link)?.role == "as administrator"
              && JoinAnswerCode.parse(memberAnswer.text)?.role == "as Anna" && answer.role == nil, "an administrator's answer says so")
        var invitedRecord = memberRecord
        invitedRecord.memberOf = nil
        invitedRecord.invitedAdministrator = true
        check(!invitedRecord.isMember && !invitedRecord.hasSSH && !memberRecord.hasSSH, "an invited administrator manages without SSH")
        let tokensJSON = #"{"tokens":[{"id":"o","name":"Owner Mac","owner":true,"grants":{},"expires_at":"2027-01-01T00:00:00Z"},{"id":"a","name":"Marco","owner":false,"grants":{"n":"admin"},"peer_id":"p7","expires_at":"2027-01-01T00:00:00Z"},{"id":"m","name":"Anna","owner":false,"grants":{"n":"member"},"expires_at":"2027-01-01T00:00:00Z"},{"id":"r","name":"gone","owner":false,"grants":{"n":"admin"},"expires_at":"2027-01-01T00:00:00Z","revoked_at":"2026-12-01T00:00:00Z"},{"id":"e","name":"old","owner":true,"grants":{},"expires_at":"2026-01-01T00:00:00Z"},{"id":"x","name":"elsewhere","owner":false,"grants":{"other":"admin"},"expires_at":"2027-01-01T00:00:00Z"}]}"#
        let tokens = (try? WTDStatus.decoder().decode(WTDTokensBody.self, from: Data(tokensJSON.utf8)))?.tokens ?? []
        let now = WTDStatus.parseDate("2026-12-02T00:00:00Z")!
        check(WTDToken.administrators(tokens, network: "n", now: now).map(\.id) == ["o", "a"], "who administers: no members, revoked, expired or other networks")

        let cardSource = (try? String(contentsOfFile: root + "/WireTunnels/Services/ServerCardService.swift", encoding: .utf8)) ?? ""
        check(cardSource.contains("\"/v1/access-requests/\\(request.id)/confirm\"") && cardSource.contains("[\"fingerprint\": fingerprint]"),
              "the administrator confirms with the typed fingerprint")

        // Links and addresses: codes as wiretunnels:// links, the public address, per-device endpoints.
        check(JoinRequestCode.parse(request.link) == request && request.link.hasPrefix("wiretunnels://join/")
              && !request.link.dropFirst("wiretunnels://join/".count).contains { $0 == "+" || $0 == "/" || $0 == "=" }, "a request code as a link")
        check(JoinAnswerCode.parse(answer.link) == answer && JoinAnswerCode.parse(answer.text) == answer, "an answer code as a link or text")
        let publicAnswer = answer.withEndpointHost("203.0.113.7")
        check(publicAnswer.endpoint == "203.0.113.7:51820" && publicAnswer.key == answer.key && publicAnswer.config.allowedIPs == answer.config.allowedIPs,
              "an answer with the public address")
        check(isPrivateHost("10.0.0.35") && isPrivateHost("192.168.1.2") && isPrivateHost("100.100.1.1") && !isPrivateHost("203.0.113.7")
              && !isPrivateHost("vpn.example.org"), "private addresses")
        check(ServerSetup.publicAddress(from: "203.0.113.7\n") == "203.0.113.7" && ServerSetup.publicAddress(from: "10.0.0.35") == nil
              && ServerSetup.publicAddress(from: "<html>") == nil && ServerSetup.publicAddress(from: "") == nil, "public address answers")
        let phoneConf = "[Interface]\nPrivateKey = K=\n\n[Peer]\nEndpoint = 10.0.0.35:51820\nAllowedIPs = 10.66.0.0/24\n"
        check(ClientConfigUpdate.withEndpointHost(phoneConf, host: "203.0.113.7").contains("Endpoint = 203.0.113.7:51820\nAllowedIPs"), "a QR's server address")
        let keptEndpoint = ClientConfigUpdate.apply(WTDClientConfig(address: "10.66.0.2/32", dns: [], serverPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", endpoint: "203.0.113.7:51820",
                                                                    allowedIPs: ["10.66.0.0/24"], persistentKeepalive: 25), to: macFile)
        check(keptEndpoint.contains("Endpoint = 10.0.0.35:51820"), "this Mac keeps the address it reaches the server with")
        check(DeviceAddressSuggestion.suggested(network: "10.0.0.35", publicAddress: "203.0.113.7") == "203.0.113.7"
              && DeviceAddressSuggestion.suggested(network: "vpn.example.org", publicAddress: "203.0.113.7") == "vpn.example.org", "suggested device address")

        // Update check: versions, channels, compatibility, the server's preflight.
        let v = { (s: String) in WTDVersion(s)! }
        check(v("0.1.0-test2") < v("0.1.0-test10") && v("0.1.0-test10") < v("0.1.0") && v("0.1.0") < v("0.1.1") && v("0.1.9") < v("0.2.0"), "version order")
        check(WTDVersion("0.1") == nil && WTDVersion("latest") == nil && WTDVersion("1.2.3.4") == nil, "only X.Y.Z[-label]")
        let tags = ["0.1.0-test1", "0.1.0-test2", "0.1.0", "0.1.1-test1", "sha256-abc", "latest"]
        check(WTDUpdate.latest(tags: tags, current: v("0.1.0"))?.description == "0.1.0", "a release server ignores test builds")
        check(WTDUpdate.latest(tags: tags, current: v("0.1.0-test2"))?.description == "0.1.1-test1", "a test server follows test builds")
        check(WTDUpdate.isSupported(v("0.1.7")) && !WTDUpdate.isSupported(v("0.2.0")) && !WTDUpdate.isSupported(v("1.0.0")), "this app manages 0.1.x")
        check(WTDUpdate.repository(of: "ghcr.io/fmdigitech/wtd-dev@sha256:0014b43025f29511f65c1102dfba3aa368f0bfe8efcd3a3c7a8a3e994e7962d9") == "fmdigitech/wtd-dev"
              && WTDUpdate.repository(of: "ghcr.io/fmdigitech/wtd:0.1.0") == "fmdigitech/wtd" && WTDUpdate.repository(of: "wtd:local") == nil, "repository of an image")
        var upd = WTDUpdate.Status(current: v("0.1.0"), latest: v("0.1.1"), image: "x", checks: [.ok("fine")])
        check(upd.available && !upd.blocked, "an update is available")
        upd.checks.append(.fail("no room"))
        check(upd.blocked, "a failed check blocks it")
        let pre = WTDUpdate.preflightChecks("free_kb=2000000\nregistry=401\nend=ok\n")
        check(pre.count == 2 && pre.allSatisfy { if case .ok = $0 { return true } else { return false } }, "room and registry: ok")
        check(WTDUpdate.preflightChecks("free_kb=100000\nregistry=000\nend=ok\n").filter { if case .fail = $0 { return true } else { return false } }.count == 2,
              "no room and no registry: blocked")

        // Activity: wtd's audit events in words.
        let auditJSON = #"{"events":[{"id":7,"at":"2026-11-30T08:00:05.123456789Z","actor":"token t-1 (WireTunnels on MacPro) via peer p-2","action":"peer.revoke","network_id":"n","peer_id":"p-3","outcome":"ok","detail":{}},{"id":3,"at":"2026-11-30T07:59:00Z","actor":"local socket","action":"access_request.confirm","outcome":"ok","detail":null}]}"#
        let audit = try? WTDStatus.decoder().decode(WTDAuditBody.self, from: Data(auditJSON.utf8)).events
        check(audit?.first?.summary == "Device revoked" && audit?.first?.who == "WireTunnels on MacPro" && audit?.first?.failed == false
              && audit?.last?.summary == "Access request confirmed" && audit?.last?.who == "local socket", "audit events")

        // Recovery kit: key and backup sealed with a passphrase; the label is readable and authenticated.
        let netKey = "0f6b2c1a-1111-2222-3333-444455556666:bmV0LWtleQ=="
        let exported = RecoveryKit.parseExport("key=c2VjcmV0LWtleQ==\nbackup=ZGF0YWJhc2U=\nnetkey=\(netKey)\nend=ok\n")
        check(exported == RecoveryKitContents(key: "c2VjcmV0LWtleQ==", backup: "ZGF0YWJhc2U=", networkKeys: [netKey]), "export-kit output")
        for bad in ["../x:bmV0", "id", "id:", "id:not base64!", "id:bmV0:bmV0"] {
            check(RecoveryKit.parseExport("key=c2VjcmV0LWtleQ==\nbackup=ZGF0YWJhc2U=\nnetkey=\(bad)\nend=ok\n") == nil, "a bad network key is refused: \(bad)")
        }
        check(RecoveryKit.parseExport("key=c2VjcmV0LWtleQ==\nbackup=ZGF0YWJhc2U=\n") == nil, "an export without end=ok is incomplete")
        check(RecoveryKit.parseExport("key=bad key!\nbackup=ZGF0YWJhc2U=\nend=ok\n") == nil, "non-base64 is refused")
        let kitLabel = RecoveryKitLabel(server: "10.0.0.35", network: "Home", created: Date(timeIntervalSince1970: 1_800_000_000))
        do {
            let sealedKit = try RecoveryKit.seal(exported!, label: kitLabel, passphrase: "correct horse battery")
            let text = String(decoding: sealedKit, as: UTF8.self)
            check(!text.contains("c2VjcmV0LWtleQ") && !text.contains("ZGF0YWJhc2U") && !text.contains("bmV0LWtleQ") && text.contains("\"network\" : \"Home\""), "the key and backup are not readable in the file")
            check(try RecoveryKit.label(sealedKit) == kitLabel, "the label reads without the passphrase")
            let (opened, openedLabel) = try RecoveryKit.open(sealedKit, passphrase: "correct horse battery")
            check(opened == exported && openedLabel == kitLabel, "the kit opens with its passphrase")
            do { _ = try RecoveryKit.open(sealedKit, passphrase: "wrong horse battery"); check(false, "wrong passphrase") }
            catch { check(error as? RecoveryKit.Failure == .wrongPassphrase, "a wrong passphrase is refused") }
            let tampered = Data(text.replacingOccurrences(of: "\"network\" : \"Home\"", with: "\"network\" : \"Work\"").utf8)
            do { _ = try RecoveryKit.open(tampered, passphrase: "correct horse battery"); check(false, "tampered label") }
            catch { check(error as? RecoveryKit.Failure == .wrongPassphrase, "a changed label makes the kit fail to open") }
            do { _ = try RecoveryKit.seal(exported!, label: kitLabel, passphrase: "short"); check(false, "weak passphrase") }
            catch { check(error as? RecoveryKit.Failure == .weakPassphrase, "a short passphrase is refused") }
            do { _ = try RecoveryKit.open(Data("{}".utf8), passphrase: "x"); check(false, "not a kit") }
            catch { check(error as? RecoveryKit.Failure == .notAKit, "another file is not a kit") }
            let old = try RecoveryKit.seal(RecoveryKitContents(key: "c2VjcmV0LWtleQ==", backup: "ZGF0YWJhc2U="), label: kitLabel, passphrase: "correct horse battery")
            do { _ = try RecoveryKit.open(old, passphrase: "correct horse battery"); check(false, "a kit without network keys") }
            catch { check(error as? RecoveryKit.Failure == .incomplete, "a kit without the networks' keys is refused") }
        } catch { check(false, "recovery kit: \(error)") }
        check(RecoveryKit.importInput(exported!) == "key=c2VjcmV0LWtleQ==\nbackup=ZGF0YWJhc2U=\nnetkey=\(netKey)\nend=ok\n", "import-kit input")
        check(ServerSetup.exportKitCommand.helper == ["export-kit"] && ServerSetup.importKitCommand(exported!).helper == ["import-kit"]
              && ServerSetup.wtctlScript.contains("VERSION=\(ServerSetup.wtctlVersion)\n") && ServerSetup.wtctlScript.contains("\nexport-kit | import-kit)\n"), "kit actions through wtctl")

        // The address after a restore: typed wins, the lost server's own address follows the new one.
        let endpoint = { ServerSetup.restoredEndpoint(inKit: $0, entered: $1, newServer: "10.0.0.50", oldServer: "10.0.0.35") }
        check(endpoint("10.0.0.35", "10.0.0.50") == "10.0.0.50", "the old server's address becomes the new one")
        check(endpoint("vpn.example.org", "10.0.0.50") == "vpn.example.org", "a name stays")
        check(endpoint("10.0.0.35", "new.example.org") == "new.example.org", "a typed address wins")
        check(endpoint("vpn.example.org", "") == "vpn.example.org", "nothing typed keeps the kit's")

        // The API is plain HTTP: a token leaves only through the server's own tunnel.
        let through = { ServerSetup.leavesThroughTunnel(routeInterface: $0, interfaceAddresses: $1, tunnelAddresses: ["10.66.0.2/32"]) }
        check(through("utun4", ["10.66.0.2"]), "through the tunnel")
        check(!through("en0", ["10.66.0.2"]) && !through("utun4", ["10.8.0.2"]) && !through("utun4", []) && !through(nil, ["10.66.0.2"]),
              "not through another interface, another VPN or no route")
        for file in ["ServerCardService", "ServerSetupService"] {
            let source = (try? String(contentsOfFile: root + "/WireTunnels/Services/\(file).swift", encoding: .utf8)) ?? ""
            check(source.components(separatedBy: "Bearer \\(token").count - 1 == source.components(separatedBy: "ServerTokenChannel.require").count - 1
                    + (file == "ServerCardService" ? 2 : 0), "every server token sender in \(file) checks the tunnel first")
        }

        // The dedicated user: one root script, wtctl only, passwords never on a command line.
        let pubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBKuGb4X0b4= WireTunnels on Mac"
        let setup = DedicatedUser.setupScript(publicKey: pubKey) ?? ""
        check(setup.contains("ALL=(root) NOPASSWD: %s") && setup.contains("visudo -cf") && setup.contains("setup=ok")
              && setup.contains("__WIRETUNNELS_WTCTL__\ncat") && setup.contains(ServerSetup.wtctlScript), "setup script installs wtctl and one checked sudo rule")
        check(DedicatedUser.setupScript(publicKey: "ssh-ed25519 AAAA' ; rm -rf / ; '") == nil, "a bad key line never reaches the script")
        check(setup.contains(ServerSetup.verifyScript) && setup.contains("mv -f \"$LIB/wtd-verify.sh.new\" \"$LIB/wtd-verify.sh\""),
              "setup installs the signature check next to wtctl")
        for marker in ["__WIRETUNNELS_WTCTL__", "__WIRETUNNELS_COMPOSE__", "__WIRETUNNELS_UPDATE__", "__WIRETUNNELS_VERIFY__"] {
            check(![ServerSetup.wtctlScript, ServerSetup.composeYAML, ServerSetup.updateScript, ServerSetup.verifyScript].contains { $0.contains(marker) }, "heredoc marker \(marker) is unique")
        }
        let viaSudo = DedicatedUser.command(.sudo, script: "echo hi", password: "pw-secret")
        let viaSu = DedicatedUser.command(.su, script: "echo hi", password: "pw-secret")
        check(!viaSudo.command.contains("pw-secret") && viaSudo.stdin == "pw-secret\n" && !viaSudo.tty, "sudo: password on stdin")
        check(!viaSu.command.contains("pw-secret") && viaSu.tty && viaSu.command.hasPrefix("LC_ALL=C LANG=C su root -c "), "su: password after the prompt, on a terminal")
        check(DedicatedUser.redact("Password: pw-secret\r\nok", ["pw-secret"]) == "Password: •••\r\nok", "passwords are redacted")
        check(DedicatedUser.elevation(from: "su\r\n") == .su && DedicatedUser.elevation(from: "sudo\n") == .sudo, "elevation")
        let helperRun = RemoteCommand(summary: "Write .env", script: "x", helper: ["write-env", "img", "51820"]).wrapped(.helper)
        check(helperRun.command == "sudo -n /usr/local/libexec/wiretunnels/wtctl 'write-env' 'img' '51820'", "helper command: \(helperRun.command)")
        check(RemoteCommand(summary: "Odd step", script: "id").wrapped(.helper).command.contains("exit 64"), "a step without a wtctl action is refused")
        let allSteps = ServerSetup.installCommands(plan: ServerPlan(endpointHost: "h"), image: "img", updateScript: "", openFirewall: "firewalld")
            + ServerSetup.removeCommands(plan: ServerPlan(endpointHost: "h"), firewall: "ufw")
            + [ServerSetup.healthCommand, ServerSetup.apiCommand("GET", "/v1/networks"), ServerSetup.containerCommand, ServerSetup.restartCommand,
               ServerSetup.logsCommand(lines: 5), ServerSetup.currentImageCommand]
        check(allSteps.allSatisfy { $0.helper != nil }, "every root step has a wtctl action: \(allSteps.filter { $0.helper == nil }.map(\.summary))")
        check(ServerProbe.parse("sudo=password\nhelper=yes\nend=ok\n").helper, "checks find wtctl")
        // An older wtctl is refused until an administrator replaces it.
        let outdated = ServerProbe.parse("os=Linux\narch=x86_64\nsudo=password\nhelper=yes\nhelper_version=4\nend=ok\n")
        check(outdated.helperOutdated && outdated.checks(plan: ServerPlan(endpointHost: "h")).first { $0.id == "sudo" }?.level == .blocker,
              "an outdated wtctl blocks the setup")
        check(!ServerProbe.parse("helper=yes\nhelper_version=\(ServerSetup.wtctlVersion)\nend=ok\n").helperOutdated, "a current wtctl")
        check(ServerSetup.toolsOutdated("4\n") && !ServerSetup.toolsOutdated("\(ServerSetup.wtctlVersion)\n"), "tools version")
        // Root never touches the files in the user's home itself, and updates wtctl before it does.
        let rootLines = setup.split(separator: "\n").filter { $0.contains("authorized_keys") || $0.contains("$H/.ssh") }
        check(rootLines.allSatisfy { $0.contains("su -s /bin/sh \"$U\" -c") || $0.contains("say ") } && !rootLines.isEmpty,
              "the key is added with the user's own rights")
        if let tools = setup.range(of: "mv -f \"$LIB/wtctl.new\""), let key = setup.range(of: "su -s /bin/sh") {
            check(tools.upperBound < key.lowerBound, "wtctl is updated before the key step")
        } else {
            check(false, "setup script steps")
        }
        checkImportKit(exported!)

        // The Server card: sudo, container, wtd's answers, log, update and uninstall.
        check(ServerSetup.sudoMode(fromCheck: "root\n") == .root && ServerSetup.sudoMode(fromCheck: "passwordless") == .passwordless
              && ServerSetup.sudoMode(fromCheck: "password") == nil, "sudo check")
        let running = ServerContainer.parse("running|Up 6 minutes (healthy)|ghcr.io/fmdigitech/wtd-dev\n")
        check(running?.isRunning == true && running?.isHealthy == true && running?.image == "ghcr.io/fmdigitech/wtd-dev", "running container")
        check(ServerContainer.parse("exited|Exited (1) 2 minutes ago|img")?.isRunning == false, "stopped container")
        check(ServerContainer.parse("") == nil, "no container")
        let statsJSON = #"{"peer_id":"p1","running":true,"endpoint":"10.8.0.33:51820","last_handshake":"2026-11-30T08:00:04.535581362Z","rx_bytes":1200,"tx_bytes":3400}"#
        let stats = try? WTDStatus.decoder().decode(WTDStatus.Stats.self, from: Data(statsJSON.utf8))
        check(stats?.rxBytes == 1200 && stats?.lastHandshake != nil, "peer stats with Go's nanoseconds")
        let handshake = stats?.lastHandshake ?? .distantPast
        check(WTDStatus.isOnline(stats, now: handshake.addingTimeInterval(60)) && !WTDStatus.isOnline(stats, now: handshake.addingTimeInterval(600)),
              "online means a handshake in the last three minutes")
        let never = try? WTDStatus.decoder().decode(WTDStatus.Stats.self, from: Data(#"{"peer_id":"p2","running":true,"rx_bytes":0,"tx_bytes":0}"#.utf8))
        check(never != nil && !WTDStatus.isOnline(never), "a peer that never connected")
        let peers = try? WTDStatus.decoder().decode(WTDStatus.PeersBody.self, from: Data(#"{"peers":[{"id":"p1","network_id":"n","name":"MacPro","public_key":"K=","address":"10.66.0.2","state":"active","note":"","created_at":"2026-11-30T08:00:05.1Z","updated_at":"2026-11-30T08:00:05Z","access":{},"effective_access":{}}]}"#.utf8))
        check(peers?.peers.first?.name == "MacPro", "peer list")
        let logLines = ServerLogLine.parse(#"{"time":"2026-11-30T08:00:04.535675272Z","level":"INFO","msg":"interface up","port":51820}"# + "\nplain text line\n")
        check(logLines.count == 2 && logLines[0].message == "interface up" && logLines[0].details == "port=51820" && logLines[0].time != nil
              && logLines[1].message == "plain text line", "log lines")
        check(ServerSetup.updateCommand(image: "img; rm -rf /") == nil
              && ServerSetup.updateCommand(image: "ghcr.io/fmdigitech/wtd@sha256:64fa6b7d")?.script.hasSuffix("./wtd-update.sh 'ghcr.io/fmdigitech/wtd@sha256:64fa6b7d'") == true,
              "update command")
        // An installation made before signature checks gets both scripts before it updates.
        let updateScript = ServerSetup.updateCommand(image: "ghcr.io/fmdigitech/wtd:0.2.0")?.script ?? ""
        check(updateScript.contains(ServerSetup.verifyScript) && updateScript.contains(ServerSetup.updateScript), "the update replaces the server's scripts")
        checkUpdateCommand()
        check(ServerSetup.logsCommand(lines: 999_999).script.contains("--tail 2000"), "log lines are capped")
        let record = ServerRecord(target: ServerTarget(host: "10.0.0.35", user: "alma"), plan: ServerPlan(endpointHost: "10.0.0.35"),
                                  networkID: "n", serverAddress: "10.66.0.1", peerID: "p1", tunnelName: "Home", tokenID: "t",
                                  image: "img", firewallOpened: "firewalld")
        // Servers saved before setupIssue existed still load, as complete.
        if let data = try? JSONEncoder().encode(record), var object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            object.removeValue(forKey: "setupIssue")
            let old = (try? JSONSerialization.data(withJSONObject: object)).flatMap { try? JSONDecoder().decode(ServerRecord.self, from: $0) }
            check(old != nil && old?.setupIssue == nil, "an older servers.json still loads")
        } else { check(false, "record encodes") }
        var partial = record
        partial.setupIssue = "This Mac did not connect to the server yet"
        let roundTrip = (try? JSONEncoder().encode(partial)).flatMap { try? JSONDecoder().decode(ServerRecord.self, from: $0) }
        check(roundTrip?.setupIssue == partial.setupIssue, "a partial setup is saved with its reason")
        let preview = ServerSetup.uninstallPreview(record)
        check(preview.contains { $0.contains("firewalld") } && preview.contains { $0.contains("cannot be undone") } && preview.contains { $0.contains("Home") },
              "uninstall preview names what goes away")

        // This Mac's key, before it is sent to a server.
        check(MacSSHKey.isPublicKeyLine("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBKuGb4X0b4= WireTunnels on Mac"), "an ed25519 public key")
        for bad in ["", "ssh-ed25519", "ssh-dss AAAA", "ssh-ed25519 not*base64", "ssh-ed25519 AAAA' ; rm -rf ~ ; '", "ssh-ed25519 AAAA\nssh-rsa BBBB"] {
            check(!MacSSHKey.isPublicKeyLine(bad), "refused key line: \(bad.debugDescription)")
        }
        check(SSHRunner.connectionProblem("alma@host: Permission denied (publickey,password).") == .authRefused, "auth refused is recognised")
        check(SSHRunner.connectionProblem("@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@") == .hostKeyChanged, "changed host key")
        check(ServerSetup.toolsAreOutdated("wtctl: unknown action: export-kit"), "old server tools are recognised")
        check(!ServerSetup.toolsAreOutdated("wtctl: bad image"), "another refusal of wtctl is not outdated tools")
        let listed = #"{"networks":[{"id":"n1","name":"Home","subnet":"10.66.0.0/24","server_address":"10.66.0.1","server_public_key":"k","listen_port":51830,"endpoint_host":"h","access":{"internet":false,"lan":false,"peer_to_peer":true}}]}"#
        check(WTDResponse.movedPort(networks: listed, id: "n1", saved: 51820) == 51830, "a moved port is found")
        check(WTDResponse.movedPort(networks: listed, id: "n1", saved: 51830) == nil, "the saved port is not a move")
        check(WTDResponse.movedPort(networks: listed, id: "n2", saved: 51820) == nil, "another network's port is ignored")
        check(WTDResponse.movedPort(networks: "no", id: "n1", saved: 51820) == nil, "an unreadable answer is ignored")
        check(ServerSetup.suggestedName("Anna\u{2019}s MacBook (2)") == "Anna's MacBook 2", "the Mac's name becomes a valid device name")
        check(ServerSetup.suggestedName("\u{1F4BB}") == "This Mac", "a name with nothing usable gets a default")

        // wtd on this Mac: the same commands in a user directory, checks for macOS, a split tunnel.
        let here = ServerTarget.thisMac
        check(here.isLocal && here.problem == nil && here.label == "this Mac", "this Mac is a target of its own")
        var herePlan = ServerPlan()
        herePlan.endpointHost = "192.168.1.20"
        let local = ServerSetup.installCommands(plan: herePlan, image: "ghcr.io/fmdigitech/wtd:0.1.0", updateScript: "", openFirewall: nil)
            + ServerSetup.removeCommands(plan: herePlan, firewall: nil) + [ServerSetup.healthCommand, ServerSetup.containerCommand, ServerSetup.currentImageCommand]
        check(local.allSatisfy { !LocalServer.localize($0.script).contains(ServerSetup.directory) }, "no local command touches the Linux directory")
        check(LocalServer.localize("rm -rf \(ServerSetup.quote(ServerSetup.directory))") == "rm -rf \(ServerSetup.quote(LocalServer.directory))",
              "uninstall removes the local directory, quoted")
        check(!LocalServer.localize(LocalServer.probeScript).contains(ServerSetup.directory), "the local probe looks in the local directory")
        let macProbe = ServerProbe.parse("local=yes\nos=Darwin\narch=arm64\ndistro=macOS 27\ndocker=installed\ndocker_server=29\ncompose=2\nudp_listen=53,\nlan_ip=192.168.1.20\nlan_mask=255.255.255.0\nend=ok\n")
        check(macProbe.local && macProbe.lanIP == "192.168.1.20" && macProbe.lanPrefix == "192.168.1.0/24", "this Mac's network is read")
        check(!macProbe.checks(plan: herePlan).contains { $0.level == ServerCheck.Level.blocker }, "a Mac with Docker Desktop passes the checks")
        check(ServerProbe.parse("local=yes\narch=arm64\ndocker=installed\nend=ok\n").checks(plan: herePlan).contains { $0.id == "docker" && $0.level == ServerCheck.Level.blocker },
              "Docker Desktop must be running")
        let full = WTDClientConfig(address: "10.66.0.2/32", dns: ["1.1.1.1"], serverPublicKey: "k", endpoint: "192.168.1.20:51820",
                                   allowedIPs: ["0.0.0.0/0", "::/0"], persistentKeepalive: 25)
        let mine = LocalServer.thisMacConfig(full, subnet: "10.66.0.0/24")
        check(mine.allowedIPs == ["10.66.0.0/24"] && mine.dns.isEmpty && mine.endpoint == "127.0.0.1:51820",
              "this Mac never sends its server's traffic back into the tunnel")
        check(herePlan.routeWarnings(EndpointRoute(address: "192.168.1.20", interfaceName: "lo0")).isEmpty, "no route warnings towards itself")

        print("PASS: server setup (\(checks.count) checks)")
    }
}
