import Foundation

@main
struct KillSwitchStoreTests {
    struct LoadFailure: Error {}

    static func main() {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("kill-switch-state.json")
        func store(boot: String = "boot-1") -> KillSwitchStore { KillSwitchStore(file: file, bootSession: boot) }
        var loaded: [String] = []
        func sync(_ store: KillSwitchStore, uid: Int, _ interfaces: [String]) {
            let entries = interfaces.map { KillSwitchEntry(interfaceName: $0, endpointHost: "198.51.100.7", endpointPort: 51820) }
            try! store.update(entries, uid: uid) { loaded = $0.map(\.interfaceName) }
        }
        func expect(_ interfaces: [String], _ message: String) {
            guard loaded == interfaces else { print("FAIL: \(message): \(loaded)"); exit(1) }
        }

        let first = store()
        sync(first, uid: 501, ["utun4"])
        expect(["utun4"], "one user's tunnel is loaded")
        sync(first, uid: 502, [])
        expect(["utun4"], "another user with nothing armed must not clear the rules")
        sync(first, uid: 502, ["utun5"])
        expect(["utun4", "utun5"], "both users' tunnels pass")

        // A restarted helper reads the same file: PF still holds the rules.
        sync(store(), uid: 502, [])
        expect(["utun4"], "a restarted helper keeps the other user's tunnels")

        do {
            try store().update([], uid: 501) { _ in throw LoadFailure() }
            print("FAIL: a failed load must be reported"); exit(1)
        } catch {}
        sync(store(), uid: 502, [])
        expect(["utun4"], "a failed load must not change what is remembered")

        sync(store(), uid: 501, [])
        expect([], "the owner clearing the last tunnel clears the rules")

        // PF rules do not survive a reboot, so what was remembered must not bring them back.
        sync(store(), uid: 501, ["utun4"])
        sync(store(boot: "boot-2"), uid: 502, [])
        expect([], "entries from before a reboot are dropped")

        try! Data("not json".utf8).write(to: file)
        sync(store(), uid: 501, ["utun7"])
        expect(["utun7"], "an unreadable file does not block the kill switch")

        let permissions = (try! FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions]) as! Int
        guard permissions == 0o600 else { print("FAIL: the state file must be private"); exit(1) }
        guard !KillSwitchStore.currentBootSession().isEmpty else { print("FAIL: no boot session"); exit(1) }
        print("PASS: the kill switch keeps each user's tunnels apart and forgets them after a reboot")
    }
}
