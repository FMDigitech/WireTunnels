// Creates the dedicated "wiretunnels" user over real SSH with the app's own code: password
// login as an administrator, su (no sudo on the server) or sudo, the setup script, then a
// key-only login as wiretunnels that may run only wtctl. See Tests/README.md for the test
// containers (Debian with sshd; user admin / admin-pw-123, root / root-pw-456, port 2299).
//
//   dedicated-user-harness <known_hosts> <private key> <public key> [sudo]
import Foundation
@main struct ServerDedicatedUserHarness {
    static func check(_ c: Bool, _ m: String) { if !c { print("FAIL: \(m)"); exit(1) }; print("ok    \(m)") }
    static func main() async {
        let a = CommandLine.arguments // kh key pub
        let extra = ["-o", "UserKnownHostsFile=\(a[1])"]
        let admin = SSHRunner(target: ServerTarget(host: "127.0.0.1", port: 2299, user: "admin"), extraOptions: extra)
        do {
            do { _ = try await admin.runWithPassword("true", password: "wrong-pw", stdin: nil, timeout: 30); check(false, "wrong password refused") }
            catch { check(error.localizedDescription.contains("refused the password"), "wrong login password: \(error.localizedDescription)") }
            let e = try await admin.runWithPassword(DedicatedUser.elevationCheck, password: "admin-pw-123", stdin: nil, timeout: 30)
            let mode: DedicatedUser.Elevation = a.count > 4 ? .sudo : .su
            check(DedicatedUser.elevation(from: e.stdout) == mode, "elevation found (\(e.stdout.trimmingCharacters(in: .whitespacesAndNewlines)))")
            let pub = try String(contentsOfFile: a[3], encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
            let script = DedicatedUser.setupScript(publicKey: pub)!
            let bad = DedicatedUser.command(mode, script: script, password: "not-root-pw")
            let badOut = try await admin.runWithPassword(bad.command, password: "admin-pw-123", stdin: bad.stdin, tty: bad.tty, timeout: 120)
            let badText = DedicatedUser.redact(badOut.stdout + badOut.stderr, ["admin-pw-123", "not-root-pw"])
            check(badOut.status != 0 && DedicatedUser.explain(status: badOut.status, output: badText).contains("not accepted"),
                  "wrong root password explained: \(DedicatedUser.explain(status: badOut.status, output: badText))")
            check(!badText.contains("not-root-pw"), "the wrong password is not in the output")
            let c = DedicatedUser.command(mode, script: script, password: mode == .sudo ? "admin-pw-123" : "root-pw-456")
            let out = try await admin.runWithPassword(c.command, password: "admin-pw-123", stdin: c.stdin, tty: c.tty, timeout: 600)
            let text = DedicatedUser.redact(out.stdout + out.stderr, ["admin-pw-123", "root-pw-456"])
            check(out.status == 0 && text.contains("setup=ok"), "user created (status \(out.status)): \(text.suffix(300))")
            check(!(out.stdout + out.stderr).contains("root-pw-456") || !text.contains("root-pw-456"), "root's password never shown")
            let wt = SSHRunner(target: ServerTarget(host: "127.0.0.1", port: 2299, user: DedicatedUser.name),
                               identityOptions: ["-i", a[2], "-o", "IdentitiesOnly=yes"], extraOptions: extra)
            let probe = ServerProbe.parse(try await wt.run(ServerSetup.probeScript, timeout: 40).stdout)
            check(probe.helper, "key login as wiretunnels, wtctl found by the checks")
            check(probe.checks(plan: ServerPlan(endpointHost: "h")).first { $0.id == "sudo" }?.level == .ok, "administrator rights: ok")
            let v = try await wt.run(RemoteCommand(summary: "version", script: "false", helper: ["version"]), sudo: .helper, timeout: 30)
            check(v.status == 0 && v.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == String(ServerSetup.wtctlVersion), "a command through wtctl")
            let none = try await wt.run(RemoteCommand(summary: "no action", script: "id"), sudo: .helper, timeout: 30)
            check(none.status == 64, "a step without a wtctl action fails instead of running as root")
            let card = try await wt.run(ServerSetup.sudoCheckScript, timeout: 30)
            check(ServerSetup.sudoMode(fromCheck: card.stdout) == .helper, "the Server card finds wtctl too")
            print("PASS")
        } catch { print("FAIL: \(error.localizedDescription)"); exit(1) }
    }
}
