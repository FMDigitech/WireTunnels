// Developer-only remote control of the running app, for testing before a release. It does not
// exist unless the app is compiled with -D WT_DEV_CONTROL (Scripts/dev/build_dev_app.sh), and
// even then it listens only while ~/Library/Application Support/WireTunnels/dev-control.enabled
// exists. Scripts/check_release_build.sh refuses a release that contains it.
#if WT_DEV_CONTROL
import Darwin
import Foundation

/// One JSON object per connection on a Unix socket of this user only:
/// {"cmd": "tunnel.connect", "tunnel": "Home"} → {"ok": true, "result": …}.
/// Named actions only: no shell, no helper calls, and never a private key or a token.
enum DevControl {
    /// Looked for by Scripts/check_release_build.sh.
    static let marker = "wiretunnels-dev-control-build"
    @MainActor private static var listener: DispatchSourceRead?

    @MainActor
    static func start() {
        let enabled = AppPaths.userRoot.appendingPathComponent("dev-control.enabled").path
        guard FileManager.default.fileExists(atPath: enabled) else { return }
        let path = AppPaths.userRoot.appendingPathComponent("dev.sock").path
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard fd >= 0, path.utf8.count < capacity else { return }
        _ = withUnsafeMutableBytes(of: &address.sun_path) { bytes in
            path.withCString { strncpy(bytes.baseAddress!.assumingMemoryBound(to: CChar.self), $0, capacity - 1) }
        }
        let previous = umask(0o177)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        umask(previous)
        guard bound == 0, listen(fd, 4) == 0 else { close(fd); return }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .global())
        source.setEventHandler { @Sendable in
            let client = accept(fd, nil, nil)
            guard client >= 0 else { return }
            var uid: uid_t = 0, gid: gid_t = 0
            guard getpeereid(client, &uid, &gid) == 0, uid == getuid() else { close(client); return }
            serve(client)
        }
        source.resume()
        listener = source
        LogService.shared.warning("Developer control is listening (\(marker))")
    }

    private nonisolated static func serve(_ client: Int32) {
        var one: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while data.count < 1 << 20, !data.contains(10) {
            let count = read(client, &buffer, buffer.count)
            guard count > 0 else { break }
            data.append(contentsOf: buffer[0..<count])
        }
        let received = data
        Task { @MainActor in
            let request = (try? JSONSerialization.jsonObject(with: received)) as? [String: Any] ?? [:]
            var answer: [String: Any]
            do { answer = ["ok": true, "result": try await DevCommands.shared.run(request)] }
            catch { answer = ["ok": false, "error": error.localizedDescription] }
            var body = (try? JSONSerialization.data(withJSONObject: answer, options: [.sortedKeys])) ?? Data("{\"ok\":false}".utf8)
            body.append(10)
            let out = body
            Task.detached {
                out.withUnsafeBytes { raw in
                    var offset = 0
                    while offset < raw.count {
                        let n = write(client, raw.baseAddress! + offset, raw.count - offset)
                        if n <= 0 { break }
                        offset += n
                    }
                }
                close(client)
            }
        }
    }
}
#endif
