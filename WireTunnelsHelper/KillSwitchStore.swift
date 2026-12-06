import Foundation

/// The kill switch is one PF anchor for the whole Mac, while each user's app only knows its own
/// tunnels. Entries are remembered per user and the anchor always gets all of them, so one user's
/// app (which clears its own list when it starts and quits) cannot remove another's protection.
///
/// Kept on disk for a restarted helper, since the PF rules stay loaded. Tied to the boot session:
/// after a reboot the rules are gone and must not come back.
final class KillSwitchStore {
    private struct State: Codable {
        let bootSession: String
        var users: [String: [KillSwitchEntry]]
    }

    private let file: URL
    private let bootSession: String
    private let lock = NSLock()

    init(file: URL, bootSession: String = KillSwitchStore.currentBootSession()) {
        self.file = file
        self.bootSession = bootSession
    }

    /// Replaces `uid`'s entries and hands `load` the entries of every user, which must become the
    /// anchor's rules (none: flush it). Nothing is remembered when `load` throws.
    func update(_ entries: [KillSwitchEntry], uid: Int, load: ([KillSwitchEntry]) throws -> Void) throws {
        // Held across `load`, so rules are never loaded from an outdated list.
        lock.lock()
        defer { lock.unlock() }
        var users = savedUsers()
        users[String(uid)] = entries.isEmpty ? nil : entries
        try load(users.keys.sorted().flatMap { users[$0] ?? [] })
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(),
                                                withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o755])
        try JSONEncoder().encode(State(bootSession: bootSession, users: users)).write(to: file, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    private func savedUsers() -> [String: [KillSwitchEntry]] {
        guard let data = try? Data(contentsOf: file),
              let state = try? JSONDecoder().decode(State.self, from: data),
              state.bootSession == bootSession else { return [:] }
        return state.users
    }

    static func currentBootSession() -> String {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0 else { return "" }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 else { return "" }
        return String(cString: buffer)
    }
}
