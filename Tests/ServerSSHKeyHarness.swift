import Foundation

// Adds a Mac key to a server with its password, as the Server assistant does when the server
// does not know the key yet: refused first, added with the password, accepted after, added only
// once, and a wrong password gives a clear message. Its own key and known_hosts; ~/.ssh untouched.
//
//   ssh-key-harness <work dir> <known_hosts> <port> <user> <password>

@main
struct ServerSSHKeyHarness {
    static func check(_ condition: Bool, _ message: String) {
        if !condition { print("FAIL: \(message)"); exit(1) }
        print("ok    \(message)")
    }

    static func main() async {
        let a = CommandLine.arguments
        guard a.count == 6 else { print("usage: work-dir known_hosts port user password"); exit(2) }
        let key = a[1] + "/mac_key"
        try? FileManager.default.removeItem(atPath: key)
        try? FileManager.default.removeItem(atPath: key + ".pub")
        let target = ServerTarget(host: "127.0.0.1", port: Int(a[3])!, user: a[4])
        let ssh = SSHRunner(target: target, identityOptions: ["-i", key, "-o", "IdentitiesOnly=yes"],
                            extraOptions: ["-o", "UserKnownHostsFile=\(a[2])"])
        do {
            _ = try await SSHRunner.exec("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "harness mac", "-f", key], stdin: nil, timeout: 20)
            let line = try String(contentsOfFile: key + ".pub", encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
            guard let pub = await MacSSHKey.describe(line, source: "mac_key.pub") else { check(false, "key described"); return }
            check(pub.type == "ED25519" && pub.fingerprint.hasPrefix("SHA256:"), "new key: \(pub.type) \(pub.fingerprint)")

            let first = try await ssh.run("true", timeout: 20)
            check(first.status != 0 && SSHRunner.connectionProblem(first.stderr) == .authRefused, "the server refuses the unknown key")

            do {
                try await ssh.installPublicKey(pub, password: "wrong-password")
                check(false, "a wrong password must fail")
            } catch {
                check(error.localizedDescription.contains("refused the password"), "wrong password: \(error.localizedDescription)")
            }
            try await ssh.installPublicKey(pub, password: a[5])
            check(true, "key added with the password")
            try await ssh.installPublicKey(pub, password: a[5])
            let after = try await ssh.run("grep -cxF \(ServerSetup.quote(pub.line)) ~/.ssh/authorized_keys; stat -c %a ~/.ssh ~/.ssh/authorized_keys", timeout: 20)
            check(after.status == 0, "key login works now")
            let lines = after.stdout.split(whereSeparator: \.isNewline).map(String.init)
            check(lines == ["1", "700", "600"], "added once, with private permissions: \(lines)")
            let bad = MacSSHKey.Public(line: "ssh-ed25519 AAAA'; touch /tmp/pwned; echo '", type: "ED25519", fingerprint: "x", source: "x")
            check(!MacSSHKey.isPublicKeyLine(bad.line), "a key line with a quote is refused before it is sent")
            print("PASS: SSH key installed with the password")
        } catch {
            print("FAIL: \(error.localizedDescription)")
            exit(1)
        }
    }
}
