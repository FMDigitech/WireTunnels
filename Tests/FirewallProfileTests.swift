import Foundation

@main
struct FirewallProfileTests {
    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            print("FAIL: \(message)")
            exit(1)
        }
    }

    /// Stands for socketfilterfw: keeps a state and records what was asked of it.
    final class Firewall {
        var state: Int
        var refuses = false
        var changes: [String] = []
        init(_ state: Int) { self.state = state }

        func run(_ arguments: [String]) -> (output: String, exitCode: Int32) {
            if arguments == ["--getglobalstate"] { return ("Firewall. (State = \(state))", 0) }
            changes.append(arguments.joined(separator: " "))
            if refuses { return ("Firewall settings cannot be modified on managed Mac computers.", 0) }
            state = arguments.last == "on" ? 1 : 0
            return ("done", 0)
        }
    }

    static func main() {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("firewall-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let journal = folder.appendingPathComponent("firewall-state.json")
        func service(_ firewall: Firewall) -> FirewallProfileService {
            try? FileManager.default.removeItem(at: journal)
            return FirewallProfileService(journalURL: journal, run: firewall.run)
        }
        var journalExists: Bool { FileManager.default.fileExists(atPath: journal.path) }

        // Off: turned on, remembered, put back.
        var firewall = Firewall(0)
        var subject = service(firewall)
        try! subject.apply()
        expect(firewall.state == 1 && journalExists, "turned on and remembered")
        let mode = (try! FileManager.default.attributesOfItem(atPath: journal.path))[.posixPermissions] as! Int
        expect(mode == 0o600, "the journal is readable by root only")
        try! subject.apply()
        expect(firewall.changes.count == 1, "applying again changes nothing")
        // A later run (after a crash) still knows what to undo.
        try! FirewallProfileService(journalURL: journal, run: firewall.run).release()
        expect(firewall.state == 0 && !journalExists, "put back off")

        // Already on, or blocking everything: the user's choice is left alone, now and later.
        for existing in [1, 2] {
            firewall = Firewall(existing)
            subject = service(firewall)
            try! subject.apply()
            try! subject.release()
            expect(firewall.state == existing && firewall.changes.isEmpty && !journalExists, "state \(existing) untouched")
        }

        // The user made it stricter while the profile was active: it stays.
        firewall = Firewall(0)
        subject = service(firewall)
        try! subject.apply()
        firewall.state = 2
        try! subject.release()
        expect(firewall.state == 2 && !journalExists, "a later choice of the user wins")

        // Nothing applied: releasing is harmless.
        firewall = Firewall(1)
        try! service(firewall).release()
        expect(firewall.changes.isEmpty, "release without a journal does nothing")

        // A Mac that refuses the change is reported, and nothing is remembered.
        firewall = Firewall(0)
        firewall.refuses = true
        subject = service(firewall)
        expect((try? subject.apply()) == nil && !journalExists, "refusal is an error")
        print("PASS: the profile firewall is turned on only when off and put back only if untouched")
    }
}
