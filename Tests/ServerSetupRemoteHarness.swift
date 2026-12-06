import Foundation

// Drives the Server assistant's remote steps against a real Linux machine over SSH, with the
// app's own code (ServerSetup, SSHRunner): checks, install, health, wtd's API, the client
// configuration through a real WireGuard client, and the removal. It does not touch the user's
// ~/.ssh: the key and known_hosts file are the harness's own. See Tests/README.md.
//
//   server-setup-harness <key> <known_hosts> <port> <user> <image> <endpoint> [sudo password]

@main
struct ServerSetupRemoteHarness {
    static func check(_ condition: Bool, _ message: String) {
        if !condition { print("FAIL: \(message)"); exit(1) }
        print("ok    \(message)")
    }

    static func shell(_ args: [String], stdin: String? = nil) async throws -> SSHRunner.Output {
        try await SSHRunner.exec("/usr/bin/env", args, stdin: stdin, timeout: 120)
    }

    static func main() async {
        let a = CommandLine.arguments
        guard a.count >= 7 else { print("usage: key known_hosts port user image endpoint [sudo password]"); exit(2) }
        let target = ServerTarget(host: "127.0.0.1", port: Int(a[3])!, user: a[4])
        let ssh = SSHRunner(target: target, identityOptions: ["-i", a[1], "-o", "IdentitiesOnly=yes"],
                            extraOptions: ["-o", "UserKnownHostsFile=\(a[2])"])
        let image = a[5]
        do {
            let keys = try await ssh.scanHostKeys()
            check(keys.first?.type == "ED25519" && keys.first?.fingerprint.hasPrefix("SHA256:") == true,
                  "host keys read: \(keys.map(\.type).joined(separator: ", "))")

            let out = try await ssh.run(ServerSetup.probeScript, timeout: 40)
            let probe = ServerProbe.parse(out.stdout)
            var plan = ServerPlan(endpointHost: a[6])
            plan.deviceName = "Harness Mac"
            plan.access = ServerAccess(internet: true, homeNetwork: false, homePrefixes: [], peerToPeer: false)
            plan.dns = ["1.1.1.1"]
            let checks = probe.checks(plan: plan)
            for c in checks { print("      check \(c.id): \(c.level) - \(c.detail)") }
            check(probe.complete && checks.allSatisfy { $0.level != .blocker }, "checks pass on the server (sudo: \(probe.sudo))")
            let sudo: SudoMode = probe.sudo == "root" ? .root : probe.sudo == "passwordless" ? .passwordless : .password(a.count > 7 ? a[7] : "")
            if case .password = sudo { check(a.count > 7, "a sudo password was given for a password sudo") }

            for command in ServerSetup.installCommands(plan: plan, image: image, updateScript: ServerSetup.updateScript, openFirewall: nil) {
                let r = try await ssh.run(command, sudo: sudo, timeout: 600)
                check(r.status == 0, "\(command.summary)\(r.status == 0 ? "" : ": " + r.stderr)")
            }
            // What reached the files is exactly what was meant: no password line, nothing else.
            // .env names the image by the digest whose signature was checked.
            let env = try await ssh.run(RemoteCommand(summary: "read .env", script: "cat \(ServerSetup.directory)/.env"), sudo: sudo)
            let pinned = env.stdout.split(separator: "\n").first { $0.hasPrefix("WTD_IMAGE=") }.map { String($0.dropFirst("WTD_IMAGE=".count)) } ?? ""
            check(pinned == image || pinned.contains("@sha256:"), "the image in .env: \(pinned)")
            for (file, expected) in [("compose.yaml", ServerSetup.composeYAML), (".env", ServerSetup.envFile(plan, image: pinned))] {
                let r = try await ssh.run(RemoteCommand(summary: "read \(file)", script: "cat \(ServerSetup.directory)/\(file)"), sudo: sudo)
                check(r.stdout == expected, "\(file) on the server is exactly the app's")
            }
            var healthy = ""
            for _ in 0..<45 {
                let r = try await ssh.run(ServerSetup.healthCommand, sudo: sudo, timeout: 30)
                if r.status == 0, r.stdout.hasPrefix("ok") { healthy = r.stdout.trimmingCharacters(in: .whitespacesAndNewlines); break }
                try await Task.sleep(nanoseconds: 2_000_000_000)
            }
            check(!healthy.isEmpty, "wtd healthy: \(healthy)")

            func api<T: Decodable>(_ m: String, _ p: String, _ t: T.Type, _ body: [String: Any]) async throws -> T {
                let r = try await ssh.run(ServerSetup.apiCommand(m, p, body: body), sudo: sudo, timeout: 60)
                return try WTDResponse.decode(t, r.stdout)
            }
            let network = try await api("POST", "/v1/networks", WTDResponse.NetworkBody.self, [
                "name": plan.networkName, "subnet": plan.subnet, "listen_port": plan.listenPort,
                "endpoint_host": plan.endpointHost, "dns": plan.dns, "access": plan.access.json]).network
            check(network.serverAddress == "10.66.0.1", "network created: \(network.name) \(network.subnet)")
            let token = try await api("POST", "/v1/tokens", WTDResponse.TokenBody.self,
                                      ["name": "WireTunnels on Harness Mac", "owner": true, "expires_in_days": 365])
            check(token.secret.hasPrefix("wtd_"), "owner token created (kept out of the output)")
            let device = DeviceKeys.generate()
            let peer = try await api("POST", "/v1/networks/\(network.id)/peers", WTDResponse.PeerBody.self,
                                     ["name": plan.deviceName, "public_key": device.publicKey])
            check(peer.clientConfig.allowedIPs == ["0.0.0.0/0", "::/0"], "device added with internet access: \(peer.clientConfig.allowedIPs)")
            let conf = peer.clientConfig.wgQuick(privateKey: device.privateKey)

            // A real WireGuard client with exactly this configuration.
            let client = "wtd-harness-client"
            _ = try? await shell(["docker", "rm", "-f", client])
            _ = try await shell(["docker", "run", "-d", "--name", client, "--cap-add", "NET_ADMIN", "--add-host", "host.docker.internal:host-gateway",
                                 "wtd-t4-client", "sleep", "300"])
            let endpointIP = try await shell(["docker", "exec", client, "sh", "-c", "getent ahostsv4 host.docker.internal | head -1 | awk '{print $1}'"])
                .stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            let setup = """
            umask 077; cat > /c.conf; priv=$(sed -n 's/^PrivateKey = //p' /c.conf); echo "$priv" > /k
            ip link add wg0 type wireguard && wg set wg0 private-key /k peer \(peer.clientConfig.serverPublicKey) endpoint \(endpointIP):\(plan.listenPort) allowed-ips 10.66.0.0/24 persistent-keepalive 1
            ip addr add \(peer.clientConfig.address) dev wg0 && ip link set wg0 up && ip route add 10.66.0.0/24 dev wg0
            """
            let up = try await shell(["docker", "exec", "-i", client, "sh", "-c", setup], stdin: conf)
            check(up.status == 0, "client configured from the generated config\(up.status == 0 ? "" : ": " + up.stderr)")
            var whoami = ""
            for _ in 0..<15 {
                let r = try await shell(["docker", "exec", client, "curl", "-s", "-m", "3", "-H", "Authorization: Bearer \(token.secret)",
                                         "http://10.66.0.1:\(ServerSetup.apiPort)/v1/whoami"])
                if r.stdout.contains("\"owner\":true") { whoami = r.stdout; break }
                try await Task.sleep(nanoseconds: 1_000_000_000)
            }
            check(!whoami.isEmpty, "the token works through the tunnel (network API answers the device)")
            _ = try? await shell(["docker", "rm", "-f", client])

            for command in ServerSetup.removeCommands(plan: plan, firewall: nil) {
                let r = try await ssh.run(command, sudo: sudo, timeout: 300)
                check(r.status == 0, "\(command.summary)\(r.status == 0 ? "" : ": " + r.stderr)")
            }
            let gone = try await ssh.run(ServerSetup.probeScript, timeout: 40)
            check(!ServerProbe.parse(gone.stdout).alreadyInstalled, "nothing left in \(ServerSetup.directory)")
            let containers = try await shell(["docker", "ps", "-a", "--filter", "name=^wtd$", "--format", "{{.Names}}"])
            let volumes = try await shell(["docker", "volume", "ls", "--filter", "name=wiretunnels_wtd-data", "--format", "{{.Name}}"])
            check(containers.stdout.isEmpty && volumes.stdout.isEmpty, "container and volume removed")
            print("PASS: server setup harness as \(target.user)")
        } catch {
            print("FAIL: \(error.localizedDescription)")
            exit(1)
        }
    }
}
