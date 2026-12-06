import CryptoKit
import Foundation
import Security

// SSH, host keys, the Keychain and device keys for the "Server" assistant. No app state here,
// so the test harness can compile it on its own.

/// One SSH command line to a server, as the user would run it.
nonisolated struct SSHRunner {
    let target: ServerTarget
    /// The keys to log in with; nil uses this Mac's (MacSSHKey). The test harness gives its own.
    var identityOptions: [String]? = nil
    /// Extra ssh options, for the test harness only (its own known_hosts file).
    var extraOptions: [String] = []

    struct Output { let status: Int32; let stdout: String; let stderr: String }

    static var knownHosts: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh/known_hosts")
    }

    private var arguments: [String] {
        ["-p", String(target.port),
         "-o", "BatchMode=yes",              // keys and agent only: no password prompt can hang the app
         "-o", "ConnectTimeout=10",
         "-o", "StrictHostKeyChecking=yes",  // an unknown or changed server stops here
         "-o", "ServerAliveInterval=15",
         "-o", "LogLevel=ERROR"] + (identityOptions ?? MacSSHKey.identityArguments) + extraOptions +
        ["\(target.user)@\(target.host)", "--"]
    }

    func run(_ command: String, stdin: String? = nil, timeout: TimeInterval = 120) async throws -> Output {
        guard target.problem == nil else { throw ServerSetupError.invalid(target.problem!) }
        if target.isLocal {
            return try await Self.exec("/bin/sh", ["-c", LocalServer.localize(command)], stdin: stdin, timeout: timeout,
                                       environment: LocalServer.environment)
        }
        return try await Self.exec("/usr/bin/ssh", arguments + [command], stdin: stdin, timeout: timeout)
    }

    func run(_ command: RemoteCommand, sudo: SudoMode, timeout: TimeInterval = 300) async throws -> Output {
        // On this Mac: the same script, as this user, whatever the sudo mode.
        if target.isLocal { return try await run(command.script, stdin: command.stdin, timeout: timeout) }
        let (line, input) = command.wrapped(sudo)
        let out = try await run(line, stdin: input, timeout: timeout)
        if out.status != 0, let problem = Self.connectionProblem(out.stderr) { throw problem }
        return out
    }

    /// SSH's own failures, as opposed to the remote command failing.
    static func connectionProblem(_ stderr: String) -> ServerSetupError? {
        if stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") { return .hostKeyChanged }
        if stderr.contains("Host key verification failed") || stderr.contains("No ED25519 host key is known") { return .hostKeyUnknown }
        if stderr.contains("Permission denied") && (stderr.contains("publickey") || stderr.contains("password")) { return .authRefused }
        if stderr.contains("Could not resolve hostname") { return .ssh("The address could not be found. Check the spelling") }
        if stderr.contains("Connection refused") { return .ssh("The server refused the connection on this port. Is SSH running, and is the port right?") }
        if stderr.contains("timed out") || stderr.contains("No route to host") {
            return .ssh("The server did not answer. Check the address, the port and that the server is on")
        }
        return nil
    }

    // MARK: This Mac's key on the server

    /// Adds this Mac's public key to the server's ~/.ssh/authorized_keys, logging in once with the
    /// server password. The password reaches ssh through SSH_ASKPASS and an environment variable of
    /// that one process: it is never written to a file, a command line or the log. The key is
    /// added only if it is not there yet, and then a key-only login proves it works.
    func installPublicKey(_ key: MacSSHKey.Public, password: String) async throws {
        guard target.problem == nil else { throw ServerSetupError.invalid(target.problem!) }
        guard !password.isEmpty else { throw ServerSetupError.invalid("Enter the server password") }
        guard MacSSHKey.isPublicKeyLine(key.line) else { throw ServerSetupError.invalid("This Mac's public key is not in a format the server accepts") }
        let askpass = try MacSSHKey.askpassScript()
        let args = ["-p", String(target.port),
                    "-o", "BatchMode=no", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes",
                    "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive",
                    "-o", "NumberOfPasswordPrompts=1", "-o", "LogLevel=ERROR"] + extraOptions
            + ["\(target.user)@\(target.host)", "--", Self.addKeyScript]
        let out = try await Self.exec("/usr/bin/ssh", args, stdin: key.line + "\n", timeout: 60,
                                      environment: ["SSH_ASKPASS": askpass.path, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0",
                                                    "WIRETUNNELS_SSH_PASSWORD": password])
        if out.status != 0 {
            if let problem = Self.connectionProblem(out.stderr) {
                if problem == .authRefused {
                    throw ServerSetupError.ssh("The server refused the password. Check it; some servers (often for root) accept only keys: then add the key in your provider's console")
                }
                throw problem
            }
            throw ServerSetupError.command("Adding this Mac's key", out.stderr.isEmpty ? "exit \(out.status)" : out.stderr)
        }
    }

    /// Runs one command logged in with the account's password instead of a key (to create the
    /// dedicated user). The password reaches ssh only through SSH_ASKPASS, as in installPublicKey.
    /// `tty` gives the command a terminal on the server, which su needs to read a password.
    func runWithPassword(_ command: String, password: String, stdin: String?, tty: Bool = false,
                         timeout: TimeInterval = 300) async throws -> Output {
        guard target.problem == nil else { throw ServerSetupError.invalid(target.problem!) }
        guard !password.isEmpty else { throw ServerSetupError.invalid("Enter the password of \(target.user)") }
        let askpass = try MacSSHKey.askpassScript()
        let args = ["-p", String(target.port)] + (tty ? ["-tt"] : []) +
            ["-o", "BatchMode=no", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes",
             "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive",
             "-o", "NumberOfPasswordPrompts=1", "-o", "LogLevel=ERROR"] + extraOptions
            + ["\(target.user)@\(target.host)", "--", command]
        let out = try await Self.exec("/usr/bin/ssh", args, stdin: stdin, timeout: timeout,
                                      environment: ["SSH_ASKPASS": askpass.path, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0",
                                                    "WIRETUNNELS_SSH_PASSWORD": password],
                                      answerAfter: tty ? DedicatedUser.suPrompt : nil)
        if out.status == 255, let problem = Self.connectionProblem(out.stderr) {
            if problem == .authRefused {
                throw ServerSetupError.ssh("The server refused the password of \(target.user). Check it; some servers accept only keys for some accounts")
            }
            throw problem
        }
        return out
    }

    /// Reads the key from stdin and appends it once. Runs as the login user, not root.
    static let addKeyScript = "sh -c 'umask 077; read -r k || exit 2; case \"$k\" in ssh-ed25519\\ *|ecdsa-sha2-*\\ *|ssh-rsa\\ *) ;; *) exit 3;; esac; "
        + "mkdir -p \"$HOME/.ssh\" && touch \"$HOME/.ssh/authorized_keys\" && chmod 700 \"$HOME/.ssh\" && chmod 600 \"$HOME/.ssh/authorized_keys\" && "
        + "(grep -qxF \"$k\" \"$HOME/.ssh/authorized_keys\" || printf \"%s\\n\" \"$k\" >> \"$HOME/.ssh/authorized_keys\")'"

    // MARK: Host keys

    struct HostKey: Identifiable, Equatable {
        let line: String        // as ssh-keyscan printed it, appended to known_hosts on confirmation
        let type: String        // ED25519, ECDSA, RSA
        let fingerprint: String // SHA256:...
        var id: String { fingerprint }
    }

    /// The keys the server presents now. Confirming them is the user's job (compare with the
    /// provider's console); the app never accepts a key on its own.
    func scanHostKeys() async throws -> [HostKey] {
        let scan = try await Self.exec("/usr/bin/ssh-keyscan", ["-p", String(target.port), "-T", "8", "-t", "ed25519,ecdsa,rsa", target.host],
                                       stdin: nil, timeout: 20)
        let lines = scan.stdout.split(whereSeparator: \.isNewline).map(String.init).filter { !$0.hasPrefix("#") && !$0.isEmpty }
        guard !lines.isEmpty else { throw ServerSetupError.ssh("The server did not present an SSH key. Check the address and the port") }
        var keys: [HostKey] = []
        for line in lines {
            let fp = try await Self.exec("/usr/bin/ssh-keygen", ["-lf", "-"], stdin: line + "\n", timeout: 10)
            // "256 SHA256:abc… host (ED25519)"
            let parts = fp.stdout.split(separator: " ")
            guard parts.count >= 4, parts[1].hasPrefix("SHA256:") else { continue }
            keys.append(HostKey(line: line, type: String(parts.last!).trimmingCharacters(in: CharacterSet(charactersIn: "()\n")),
                                fingerprint: String(parts[1])))
        }
        return keys.sorted { order($0.type) < order($1.type) }
    }

    private func order(_ type: String) -> Int { ["ED25519": 0, "ECDSA": 1, "RSA": 2][type] ?? 3 }

    /// Adds the confirmed keys to ~/.ssh/known_hosts, where ssh (and Terminal) look for them.
    func trust(_ keys: [HostKey]) throws {
        let fm = FileManager.default
        let dir = Self.knownHosts.deletingLastPathComponent()
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        if !fm.fileExists(atPath: Self.knownHosts.path) {
            fm.createFile(atPath: Self.knownHosts.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        let existing = (try? String(contentsOf: Self.knownHosts, encoding: .utf8)) ?? ""
        let separator = existing.isEmpty || existing.hasSuffix("\n") ? "" : "\n"
        let handle = try FileHandle(forWritingTo: Self.knownHosts)
        defer { try? handle.close() }
        try handle.seekToEnd()
        try handle.write(contentsOf: Data((separator + keys.map(\.line).joined(separator: "\n") + "\n").utf8))
    }

    // MARK: Processes

    /// `answerAfter`: hold stdin back until the output shows this text, then send it and keep the
    /// input open. su reads its password from a terminal and throws away what arrived before it
    /// asked, so the password must follow the prompt.
    static func exec(_ path: String, _ args: [String], stdin: String?, timeout: TimeInterval,
                     environment: [String: String]? = nil, answerAfter prompt: String? = nil) async throws -> Output {
        try await withCheckedThrowingContinuation { continuation in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: path)
            process.arguments = args
            if let environment { process.environment = ProcessInfo.processInfo.environment.merging(environment) { _, new in new } }
            let out = Pipe(), err = Pipe(), input = Pipe()
            process.standardOutput = out
            process.standardError = err
            process.standardInput = stdin == nil ? FileHandle.nullDevice : input
            let stdoutData = DataBox(), stderrData = DataBox()
            let answered = Once()
            out.fileHandleForReading.readabilityHandler = { h in
                let d = h.availableData
                if d.isEmpty { h.readabilityHandler = nil; return }
                stdoutData.append(d)
                if let prompt, let stdin, stdoutData.text.contains(prompt) {
                    answered.run { input.fileHandleForWriting.write(Data(stdin.utf8)) }
                }
            }
            err.fileHandleForReading.readabilityHandler = { h in
                let d = h.availableData
                if d.isEmpty { h.readabilityHandler = nil } else { stderrData.append(d) }
            }
            let finished = Once()
            process.terminationHandler = { p in
                // Let the pipes drain before reading what was collected.
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.1) {
                    out.fileHandleForReading.readabilityHandler = nil
                    err.fileHandleForReading.readabilityHandler = nil
                    stdoutData.append(out.fileHandleForReading.readDataToEndOfFile())
                    stderrData.append(err.fileHandleForReading.readDataToEndOfFile())
                    finished.run {
                        continuation.resume(returning: Output(status: p.terminationStatus, stdout: stdoutData.text, stderr: stderrData.text))
                    }
                }
            }
            do {
                try process.run()
            } catch {
                finished.run { continuation.resume(throwing: ServerSetupError.ssh("\(path) could not start: \(error.localizedDescription)")) }
                return
            }
            if let stdin, prompt == nil {
                DispatchQueue.global().async {
                    input.fileHandleForWriting.write(Data(stdin.utf8))
                    try? input.fileHandleForWriting.close()
                }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                guard process.isRunning else { return }
                process.terminate()
                finished.run { continuation.resume(throwing: ServerSetupError.ssh("No answer after \(Int(timeout)) seconds")) }
            }
        }
    }
}

private nonisolated final class DataBox: @unchecked Sendable {
    private var data = Data()
    private let lock = NSLock()
    func append(_ d: Data) { lock.lock(); data.append(d); lock.unlock() }
    var text: String { lock.lock(); defer { lock.unlock() }; return String(decoding: data, as: UTF8.self) }
}

private nonisolated final class Once: @unchecked Sendable {
    private var done = false
    private let lock = NSLock()
    func run(_ f: () -> Void) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first { f() }
    }
}

// MARK: - This Mac's SSH key

/// The key this Mac logs in with. The app uses the user's existing keys (and agent) when there
/// are some; otherwise it makes one of its own, `~/.ssh/wiretunnels_ed25519`, which Terminal can
/// use too. It has no passphrase, like most SSH keys on a Mac: FileVault protects it at rest.
nonisolated enum MacSSHKey {
    struct Public: Equatable {
        let line: String        // "ssh-ed25519 AAAA… comment"
        let type: String        // ED25519
        let fingerprint: String // SHA256:…
        let source: String      // file name, or "SSH agent"
    }

    static var sshDir: URL { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh", isDirectory: true) }
    static var appKey: URL { sshDir.appendingPathComponent("wiretunnels_ed25519") }
    static let defaultNames = ["id_ed25519", "id_ecdsa", "id_rsa"]

    /// Private keys on disk that ssh should try, the app's own first.
    static var identityFiles: [URL] {
        ([appKey] + defaultNames.map { sshDir.appendingPathComponent($0) }).filter { FileManager.default.fileExists(atPath: $0.path) }
    }

    /// -i for each existing key. Passing any -i stops ssh from trying the default files on its
    /// own, so they are listed too; agent keys are still offered.
    static var identityArguments: [String] { identityFiles.flatMap { ["-i", $0.path] } }

    /// The public key the server needs to know, or nil when this Mac has none.
    static func current() async -> Public? {
        for file in identityFiles {
            let pub = file.appendingPathExtension("pub")
            if let line = try? String(contentsOf: pub, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
               let key = await describe(line, source: pub.lastPathComponent) {
                return key
            }
        }
        if let agent = try? await SSHRunner.exec("/usr/bin/ssh-add", ["-L"], stdin: nil, timeout: 5), agent.status == 0,
           let line = agent.stdout.split(whereSeparator: \.isNewline).first.map(String.init) {
            return await describe(line, source: "SSH agent")
        }
        return nil
    }

    static func describe(_ line: String, source: String) async -> Public? {
        guard isPublicKeyLine(line), let fp = try? await SSHRunner.exec("/usr/bin/ssh-keygen", ["-lf", "-"], stdin: line + "\n", timeout: 10) else { return nil }
        let parts = fp.stdout.split(separator: " ")
        guard parts.count >= 3, parts[1].hasPrefix("SHA256:") else { return nil }
        return Public(line: line, type: String(parts.last!).trimmingCharacters(in: CharacterSet(charactersIn: "()\n")),
                      fingerprint: String(parts[1]), source: source)
    }

    static func isPublicKeyLine(_ line: String) -> Bool {
        let fields = line.split(separator: " ")
        guard fields.count >= 2, ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"].contains(String(fields[0])),
              Data(base64Encoded: String(fields[1])) != nil else { return false }
        return !line.contains("\n") && !line.contains("'")
    }

    /// Makes ~/.ssh/wiretunnels_ed25519. Never overwrites an existing file.
    static func create(comment: String) async throws -> Public {
        let fm = FileManager.default
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard !fm.fileExists(atPath: appKey.path) else {
            if let key = await current() { return key }
            throw ServerSetupError.invalid("\(appKey.path) exists but cannot be read")
        }
        let safeComment = String(comment.filter { $0.isASCII && ($0.isLetter || $0.isNumber || " ._-".contains($0)) }.prefix(60))
        let out = try await SSHRunner.exec("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", safeComment, "-f", appKey.path],
                                           stdin: nil, timeout: 20)
        guard out.status == 0, let key = await current() else {
            throw ServerSetupError.invalid("ssh-keygen could not create the key: \(out.stderr)")
        }
        return key
    }

    /// A tiny askpass helper that prints the password from its environment. Rewritten each time,
    /// owner-only; it contains no secret.
    static func askpassScript() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("wiretunnels-askpass-\(getuid())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let file = dir.appendingPathComponent("askpass.sh")
        try? FileManager.default.removeItem(at: file)
        guard FileManager.default.createFile(atPath: file.path, contents: Data("#!/bin/sh\nprintf '%s\\n' \"$WIRETUNNELS_SSH_PASSWORD\"\n".utf8),
                                             attributes: [.posixPermissions: 0o700]) else {
            throw ServerSetupError.invalid("Could not prepare the password helper")
        }
        return file
    }
}

// MARK: - Secrets

/// The owner token of a server, kept in the login Keychain and never written to a file.
nonisolated enum ServerTokenStore {
    private static let service = "WireTunnels server API token"

    static func save(_ token: String, for id: UUID) throws {
        delete(id)
        let item: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                   kSecAttrAccount as String: id.uuidString, kSecValueData as String: Data(token.utf8),
                                   kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw ServerSetupError.invalid("The Keychain refused the server's token (\(status))") }
    }

    static func load(_ id: UUID) -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: id.uuidString, kSecReturnData as String: true]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(_ id: UUID) {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: id.uuidString]
        SecItemDelete(query as CFDictionary)
    }
}

nonisolated enum DeviceKeys {
    /// A new WireGuard key pair made on this Mac. The private key goes only into this Mac's tunnel.
    static func generate() -> (privateKey: String, publicKey: String) {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return (key.rawRepresentation.base64EncodedString(), key.publicKey.rawRepresentation.base64EncodedString())
    }
}

