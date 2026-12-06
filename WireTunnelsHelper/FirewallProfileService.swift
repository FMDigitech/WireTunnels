import Foundation

/// Turns the macOS application firewall on for a network profile and puts it back.
///
/// It only ever turns on a firewall that was off, and notes that in a journal before doing it, so
/// `release` (also in a later run after a crash or restart) turns it off again. A firewall the user
/// had on, or changed while the profile was active, is never turned off.
final class FirewallProfileService {
    enum FirewallError: LocalizedError {
        case failed(String)

        var errorDescription: String? {
            switch self {
            case .failed(let message): return "The firewall could not be changed: \(message)"
            }
        }
    }

    private struct Journal: Codable {
        let previousState: Int
    }

    static let shared = FirewallProfileService(
        journalURL: URL(fileURLWithPath: "/Library/Application Support/WireTunnels/firewall-state.json"),
        run: FirewallProfileService.socketfilterfw)

    private let journalURL: URL
    private let run: ([String]) -> (output: String, exitCode: Int32)
    private let lock = NSLock()

    init(journalURL: URL, run: @escaping ([String]) -> (output: String, exitCode: Int32)) {
        self.journalURL = journalURL
        self.run = run
    }

    func apply() throws {
        lock.lock()
        defer { lock.unlock() }
        guard try state() == 0 else { return }
        let hadJournal = FileManager.default.fileExists(atPath: journalURL.path)
        // Written before the change: a crash in between must still be recoverable.
        try writeJournal(Journal(previousState: 0))
        do {
            try set(on: true)
        } catch {
            if !hadJournal { try? FileManager.default.removeItem(at: journalURL) }
            throw error
        }
    }

    /// Safe to call at any time.
    func release() throws {
        lock.lock()
        defer { lock.unlock() }
        guard FileManager.default.fileExists(atPath: journalURL.path) else { return }
        // 1 is what `apply` set; anything else means the user chose since then.
        if try state() == 1 { try set(on: false) }
        try FileManager.default.removeItem(at: journalURL)
    }

    /// 0 off, 1 on, 2 blocking all incoming connections.
    private func state() throws -> Int {
        let result = run(["--getglobalstate"])
        for state in 0...2 where result.output.contains("(State = \(state))") { return state }
        throw FirewallError.failed(result.output.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private func set(on: Bool) throws {
        let result = run(["--setglobalstate", on ? "on" : "off"])
        // A managed Mac can refuse and still exit successfully: read the state back.
        guard result.exitCode == 0, try (state() != 0) == on else {
            throw FirewallError.failed(result.output.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }

    private func writeJournal(_ journal: Journal) throws {
        do {
            try FileManager.default.createDirectory(at: journalURL.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o755])
            try JSONEncoder().encode(journal).write(to: journalURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: journalURL.path)
        } catch {
            throw FirewallError.failed(error.localizedDescription)
        }
    }

    private static func socketfilterfw(_ arguments: [String]) -> (output: String, exitCode: Int32) {
        let result = CommandRunner().run(
            executable: URL(fileURLWithPath: "/usr/libexec/ApplicationFirewall/socketfilterfw"),
            arguments: arguments, timeout: 10)
        return (result.stdout + result.stderr, result.exitCode)
    }
}
