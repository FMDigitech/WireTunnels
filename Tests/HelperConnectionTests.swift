import Foundation

@objc protocol WireguardHelperProtocol {
    func status(reply: @escaping (Bool) -> Void)
    func stop(reply: @escaping (Bool) -> Void)
}

enum CommandError: Error { case connectionFailed, operationTimedOut(String), connectionInterrupted(String) }

@MainActor final class LogService {
    static let shared = LogService()
    func info(_ message: String) {}
    func warning(_ message: String) {}
    func error(_ message: String) {}
}

/// Like the real helper: a session and a queue per connection. Its status never answers in time.
final class Helper: NSObject, WireguardHelperProtocol, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: WireguardHelperProtocol.self)
        connection.exportedObject = Helper()
        connection.resume()
        return true
    }
    func status(reply: @escaping (Bool) -> Void) { Thread.sleep(forTimeInterval: 3); reply(true) }
    func stop(reply: @escaping (Bool) -> Void) { Thread.sleep(forTimeInterval: 1); reply(true) }
}

@main struct HelperConnectionTests {
    @MainActor static func main() async {
        let delegate = Helper()
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        let service = Service(endpoint: listener.endpoint)

        // Issue #51: Disconnect was pressed while a status poll was stuck.
        let poll = Task { try await service.poll() }
        try? await Task.sleep(nanoseconds: 200_000_000)
        let started = Date()
        do { try await service.stop() } catch { fatalError("The stop failed with the stuck poll: \(error)") }
        precondition(Date().timeIntervalSince(started) < 2, "The stop waited behind the stuck poll")
        if case .success = await poll.result { fatalError("The poll was meant to time out") }
        print("A stuck status poll does not block or fail a tunnel stop")
    }
}
