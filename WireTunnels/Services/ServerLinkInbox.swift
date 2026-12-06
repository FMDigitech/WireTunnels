import Combine
import Foundation

/// Request and answer codes opened as links (wiretunnels://join/…, wiretunnels://access/…). The
/// app delegate drops them here; the Server screen opens the right window with the code filled in.
/// A link only fills a field: nothing is sent or confirmed without the user pressing a button.
@MainActor
final class ServerLinkInbox: ObservableObject {
    static let shared = ServerLinkInbox()

    /// A request code from someone who wants to join (for the administrator).
    @Published var request: String?
    /// An answer code from the administrator (for the Mac that asked).
    @Published var answer: String?

    func receive(_ url: URL) {
        let text = url.absoluteString
        if let code = JoinRequestCode.parse(text) {
            request = code.text
        } else if let code = JoinAnswerCode.parse(text) {
            answer = code.text
        }
    }
}
