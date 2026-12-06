import SwiftUI

/// Dismissible card at the top of the dashboard that invites the user to star the project on
/// GitHub once the app has proved useful. Dismissal is remembered locally; nothing is sent.
struct FeedbackBanner: View {
    @AppStorage("feedbackFirstSeen") private var firstSeen = 0.0
    // A new key for 1.2.0: people who closed the older tip are asked once more.
    @AppStorage("feedbackStarDismissed") private var starDismissed = false
    @AppStorage(FeedbackStats.connectionsKey) private var connections = 0
    @Environment(\.openURL) private var openURL

    var body: some View {
        Group {
            if FeedbackPrompt.next(
                starDismissed: starDismissed,
                connections: connections,
                firstSeen: firstSeen == 0 ? Date() : Date(timeIntervalSince1970: firstSeen)
            ) != nil {
                card
            }
        }
        .onAppear {
            if firstSeen == 0 { firstSeen = Date().timeIntervalSince1970 }
        }
    }

    private var card: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: "star.fill")
                    .font(.title2)
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Enjoying WireTunnels?")
                        .font(.headline)
                    Text("A star on GitHub helps other people find it. The app sends nothing; the button only opens the page.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Star on GitHub") {
                    openURL(FeedbackLinks.repository)
                    starDismissed = true
                }
                .buttonStyle(.borderedProminent)
                Button("Not now") { starDismissed = true }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.regularMaterial)
            Divider()
        }
    }
}
