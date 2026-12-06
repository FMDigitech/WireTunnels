import Foundation

@main
struct FeedbackPromptTests {
    static func main() {
        let start = Date(timeIntervalSince1970: 1_000_000)
        let day: TimeInterval = 24 * 3600
        func next(dismissed: Bool = false, connections: Int, after days: Double) -> FeedbackPrompt? {
            FeedbackPrompt.next(starDismissed: dismissed, connections: connections,
                                firstSeen: start, now: start.addingTimeInterval(days * day))
        }
        precondition(next(connections: 0, after: 0) == nil, "A brand-new install is never greeted")
        precondition(next(connections: 50, after: 2) == nil, "Not before a few days of use")
        precondition(next(connections: 2, after: 30) == nil, "Not before a few connections")
        precondition(next(connections: 3, after: 3) == .star, "The star invitation appears once both are met")
        precondition(next(dismissed: true, connections: 50, after: 30) == nil, "A dismissed invitation stays dismissed")

        let suite = "wiretunnels-feedback-tests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        for _ in 0..<4 { FeedbackStats.recordConnection(defaults: defaults) }
        precondition(defaults.integer(forKey: FeedbackStats.connectionsKey) == 4, "Connections are counted")

        let environment = FeedbackReport.Environment(appVersion: "1.2.0", build: "12", macOS: "26.1.0",
                                                     architecture: "Apple silicon")
        for kind in [FeedbackReport.Kind.problem, .idea] {
            let url = FeedbackReport.url(kind, environment: environment)
            let components = URLComponents(url: url, resolvingAgainstBaseURL: false)!
            precondition(components.host == "github.com" && components.path == "/FMDigitech/WireTunnels/issues/new",
                         "The report opens the new-issue page of the project")
            let items = Dictionary(uniqueKeysWithValues: components.queryItems!.map { ($0.name, $0.value ?? "") })
            precondition(items["title"] == kind.title, "The title is filled in")
            precondition(items["labels"] == kind.label, "The label is filled in")
            let body = items["body"] ?? ""
            precondition(body.contains("WireTunnels 1.2.0 (12) · macOS 26.1.0 · Apple silicon"),
                         "The body names the app, macOS and the architecture")
            precondition(body.contains("Do not paste private keys"), "The body warns about secrets")
            precondition(url.absoluteString.count < 2000, "The link stays short enough for a browser and GitHub")
        }
        precondition(!FeedbackReport.Environment.current.appVersion.isEmpty, "The running app can describe itself")
        print("PASS: the star invitation waits for use, and the report link carries only version, macOS and architecture")
    }
}
