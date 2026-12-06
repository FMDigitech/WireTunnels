import Foundation

/// The GitHub nudge the dashboard may show: a star invitation. It is never sent anywhere:
/// the button only opens a URL in the browser, so the app stays free of analytics.
enum FeedbackPrompt: Equatable {
    case star

    /// The invitation waits until the app has proved useful: a few connections the user made
    /// themselves, and a few days of use. It never greets a brand-new install.
    static let minimumConnections = 3
    static let minimumAge: TimeInterval = 3 * 24 * 3600

    static func next(starDismissed: Bool, connections: Int,
                     firstSeen: Date, now: Date = Date()) -> FeedbackPrompt? {
        guard !starDismissed else { return nil }
        guard connections >= minimumConnections,
              now.timeIntervalSince(firstSeen) >= minimumAge else { return nil }
        return .star
    }
}

/// A local counter of connections the user started. It only decides when the star invitation
/// may appear; it never leaves the Mac.
enum FeedbackStats {
    static let connectionsKey = "feedbackConnections"

    static func recordConnection(defaults: UserDefaults = .standard) {
        defaults.set(defaults.integer(forKey: connectionsKey) + 1, forKey: connectionsKey)
    }
}

enum FeedbackLinks {
    static let repository = URL(string: "https://github.com/FMDigitech/WireTunnels")!
    static let newIssue = "https://github.com/FMDigitech/WireTunnels/issues/new"
}

/// A GitHub issue the user can review and send with their own account. The app sends nothing:
/// it opens a page whose title and body are already filled in. Only the app version, the
/// macOS version and the Mac's architecture are included; never a tunnel, a key or an address.
enum FeedbackReport {
    enum Kind: Equatable {
        case problem, idea

        var title: String { self == .problem ? "Problem: " : "Idea: " }
        var label: String { self == .problem ? "bug" : "enhancement" }

        var body: String {
            switch self {
            case .problem:
                return """
                **What happened?**


                **What did you expect?**


                **How can we reproduce it?**


                """
            case .idea:
                return """
                **What would you like WireTunnels to do?**


                **Why would it help you?**


                """
            }
        }
    }

    struct Environment: Equatable {
        var appVersion: String
        var build: String
        var macOS: String
        var architecture: String

        var summary: String {
            "WireTunnels \(appVersion) (\(build)) · macOS \(macOS) · \(architecture)"
        }

        /// The values of the app that is running now.
        static var current: Environment {
            let info = Bundle.main.infoDictionary
            let os = ProcessInfo.processInfo.operatingSystemVersion
            #if arch(arm64)
            let architecture = "Apple silicon"
            #else
            let architecture = "Intel"
            #endif
            return Environment(
                appVersion: info?["CFBundleShortVersionString"] as? String ?? "unknown",
                build: info?["CFBundleVersion"] as? String ?? "unknown",
                macOS: "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",
                architecture: architecture
            )
        }
    }

    static func url(_ kind: Kind, environment: Environment = .current) -> URL {
        var body = kind.body
        body += "---\n\(environment.summary)\n"
        body += "<!-- Do not paste private keys or full configurations here. -->\n"
        var components = URLComponents(string: FeedbackLinks.newIssue)!
        components.queryItems = [
            URLQueryItem(name: "title", value: kind.title),
            URLQueryItem(name: "body", value: body),
            URLQueryItem(name: "labels", value: kind.label),
        ]
        return components.url!
    }
}
