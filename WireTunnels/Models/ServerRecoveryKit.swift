import CommonCrypto
import CryptoKit
import Foundation

// The recovery kit (ROADMAP-PIATTAFORMA.md 1.3, project point 12): wtd's encryption key, a
// verified backup and the private keys of the networks, in one file the user keeps, sealed with
// a passphrase the user chooses. With the
// kit and the passphrase the app rebuilds the server elsewhere; without the passphrase the file is
// useless to whoever finds it. AES-GCM with a key from PBKDF2-SHA256; the label (server, network,
// date) stays readable to recognise the file and is authenticated with the content.

nonisolated struct RecoveryKitContents: Codable, Equatable {
    /// wtd's store key and the backup, base64 as wtd export-kit prints them.
    let key: String
    let backup: String
    /// The private key of each network, "<network id>:<base64>". Without them a restored
    /// server cannot bring its networks up. Nil only in a kit made by an earlier test build.
    var networkKeys: [String]? = nil
}

nonisolated struct RecoveryKitLabel: Codable, Equatable {
    let server: String
    let network: String
    let created: Date
}

nonisolated enum RecoveryKit {
    static let fileExtension = "wtkit"
    static let minimumPassphrase = 10
    static let iterations: UInt32 = 600_000

    private struct Envelope: Codable {
        let format: String
        let version: Int
        let kdf: String
        let iterations: UInt32
        let salt: String
        let label: RecoveryKitLabel
        let sealed: String
    }

    enum Failure: LocalizedError, Equatable {
        case notAKit, wrongPassphrase, weakPassphrase, unsupported, incomplete
        var errorDescription: String? {
            switch self {
            case .notAKit: return "This file is not a WireTunnels recovery kit"
            case .wrongPassphrase: return "The passphrase does not open this recovery kit"
            case .weakPassphrase: return "Use a passphrase of at least \(RecoveryKit.minimumPassphrase) characters"
            case .unsupported: return "This recovery kit was made by a newer WireTunnels: update the app"
            case .incomplete: return "This recovery kit does not hold the networks' keys, so it cannot restore them. Make a new one from the server"
            }
        }
    }

    /// wtd export-kit's output: key=, backup=, one netkey= for each network, end=ok.
    static func parseExport(_ output: String) -> RecoveryKitContents? {
        var key: String?, backup: String?, complete = false
        var networkKeys: [String] = []
        for line in output.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("key=") { key = String(line.dropFirst(4)) }
            else if line.hasPrefix("backup=") { backup = String(line.dropFirst(7)) }
            else if line.hasPrefix("netkey=") { networkKeys.append(String(line.dropFirst(7))) }
            else if line == "end=ok" { complete = true }
        }
        guard complete, let key, let backup, isBase64(key), isBase64(backup), networkKeys.allSatisfy(isNetworkKey) else { return nil }
        return RecoveryKitContents(key: key, backup: backup, networkKeys: networkKeys)
    }

    /// What wtd import-kit reads on stdin.
    static func importInput(_ contents: RecoveryKitContents) -> String {
        let lines = ["key=\(contents.key)", "backup=\(contents.backup)"]
            + (contents.networkKeys ?? []).map { "netkey=\($0)" } + ["end=ok"]
        return lines.joined(separator: "\n") + "\n"
    }

    /// A network id and its key: nothing that could add a line to wtd's input.
    private static func isNetworkKey(_ entry: String) -> Bool {
        let parts = entry.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty,
              parts[0].allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }) else { return false }
        return isBase64(String(parts[1]))
    }

    static func seal(_ contents: RecoveryKitContents, label: RecoveryKitLabel, passphrase: String) throws -> Data {
        guard passphrase.count >= minimumPassphrase else { throw Failure.weakPassphrase }
        var salt = Data(count: 16)
        let ok = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        guard ok == errSecSuccess else { throw Failure.notAKit }
        let key = try derive(passphrase, salt: salt, iterations: iterations)
        let labelData = try labelBytes(label)
        let sealed = try AES.GCM.seal(try JSONEncoder().encode(contents), using: key, authenticating: labelData)
        guard let combined = sealed.combined else { throw Failure.notAKit }
        let envelope = Envelope(format: "wiretunnels-recovery-kit", version: 1, kdf: "pbkdf2-sha256", iterations: iterations,
                                salt: salt.base64EncodedString(), label: label, sealed: combined.base64EncodedString())
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(envelope)
    }

    /// The label without the passphrase, to show which server a kit belongs to.
    static func label(_ data: Data) throws -> RecoveryKitLabel {
        try envelope(data).label
    }

    static func open(_ data: Data, passphrase: String) throws -> (RecoveryKitContents, RecoveryKitLabel) {
        let env = try envelope(data)
        guard let salt = Data(base64Encoded: env.salt), let combined = Data(base64Encoded: env.sealed) else { throw Failure.notAKit }
        let key = try derive(passphrase, salt: salt, iterations: env.iterations)
        let plain: Data
        do {
            plain = try AES.GCM.open(try AES.GCM.SealedBox(combined: combined), using: key, authenticating: try labelBytes(env.label))
        } catch {
            throw Failure.wrongPassphrase
        }
        guard let contents = try? JSONDecoder().decode(RecoveryKitContents.self, from: plain),
              isBase64(contents.key), isBase64(contents.backup),
              (contents.networkKeys ?? []).allSatisfy(isNetworkKey) else { throw Failure.notAKit }
        // A kit without them (an earlier test build) cannot bring the networks up again.
        guard contents.networkKeys != nil else { throw Failure.incomplete }
        return (contents, env.label)
    }

    /// The label as authenticated data: a fixed encoding, so a changed label fails to open.
    private static func labelBytes(_ label: RecoveryKitLabel) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(label)
    }

    private static func envelope(_ data: Data) throws -> Envelope {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let env = try? decoder.decode(Envelope.self, from: data), env.format == "wiretunnels-recovery-kit" else { throw Failure.notAKit }
        guard env.version == 1, env.kdf == "pbkdf2-sha256" else { throw Failure.unsupported }
        guard (100_000...10_000_000).contains(env.iterations) else { throw Failure.notAKit }
        return env
    }

    private static func derive(_ passphrase: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
        var out = Data(count: 32)
        let password = Array(passphrase.utf8).map { CChar(bitPattern: $0) }
        let status = out.withUnsafeMutableBytes { outBytes in
            salt.withUnsafeBytes { saltBytes in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, password.count,
                                     saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations,
                                     outBytes.bindMemory(to: UInt8.self).baseAddress, 32)
            }
        }
        guard status == kCCSuccess else { throw Failure.notAKit }
        return SymmetricKey(data: out)
    }

    static func isBase64(_ text: String) -> Bool {
        !text.isEmpty && text.count % 4 == 0 && text.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "+" || $0 == "/" || $0 == "=") }
    }
}

nonisolated extension ServerSetup {
    /// Stops wtd for a few seconds, runs one of its kit commands in its own image and starts it
    /// again (the same steps as wtctl). wtd checks the whole kit; nothing is staged on the server.
    private static func kitScript(_ command: String) -> String {
        "cd \(quote(directory)) || exit 1; docker compose stop wtd >/dev/null 2>&1 </dev/null; s=0; "
            + "docker compose run --rm -T --no-deps wtd \(command) -config \(containerConfig) || s=$?; "
            + "docker compose up -d wtd >/dev/null 2>&1 </dev/null; exit $s"
    }

    /// Prints the recovery kit: store key, verified backup and the networks' keys.
    static let exportKitCommand = RemoteCommand(summary: "Write a backup for the recovery kit",
        script: kitScript("export-kit"), helper: ["export-kit"])

    /// The address a restored network hands out. One typed in the assistant wins. The kit's is
    /// replaced when it was the lost server's own address; a name or another address stays, as it
    /// can be pointed at the new server.
    static func restoredEndpoint(inKit: String, entered: String, newServer: String, oldServer: String?) -> String {
        if !entered.isEmpty, entered != newServer { return entered }
        if inKit == oldServer { return newServer }
        return inKit
    }

    /// Restores a recovery kit in place of the current data (the kit goes on stdin).
    static func importKitCommand(_ contents: RecoveryKitContents) -> RemoteCommand {
        RemoteCommand(summary: "Restore the recovery kit", script: kitScript("import-kit"),
            stdin: RecoveryKit.importInput(contents), helper: ["import-kit"])
    }
}
