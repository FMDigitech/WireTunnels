import Foundation

func check(_ condition: Bool, _ message: String) {
    if !condition { print("FAIL: \(message)"); exit(1) }
}

func pair() -> (Int32, Int32) {
    var fds: [Int32] = [0, 0]
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0, "socketpair")
    return (fds[0], fds[1])
}

@main struct SplitSocketTests {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        // Far more idle connections than GCD has threads must not stop other work.
        let idle = (0..<100).map { _ in pair() }
        let woken = DispatchGroup()
        for (fd, _) in idle { woken.enter(); whenReady(fd) { close(fd); woken.leave() } }
        let other = DispatchSemaphore(value: 0)
        DispatchQueue.global().async { other.signal() }
        check(other.wait(timeout: .now() + 2) == .success, "idle connections keep no thread busy")
        for (_, peer) in idle { close(peer) }
        check(woken.wait(timeout: .now() + 2) == .success, "every reader wakes when its peer closes")

        // More than a socket buffer, to a reader that starts late: all of it arrives.
        let (writer, reader) = pair()
        _ = fcntl(writer, F_SETFL, O_NONBLOCK)
        let data = Data((0..<4_000_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        let sent = DispatchSemaphore(value: 0)
        sendAll(writer, data) { ok in check(ok, "send succeeds"); close(writer); sent.signal() }
        usleep(100_000)
        var received = Data()
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while case let count = recv(reader, &buffer, buffer.count, 0), count > 0 { received.append(buffer, count: count) }
        check(sent.wait(timeout: .now() + 2) == .success && received == data, "a slow reader gets every byte in order")
        close(reader)

        // A refused connection reports its errno instead of looking connected.
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(1).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        let refused = DispatchSemaphore(value: 0)
        connectSocket(fd, to: withUnsafeBytes(of: &address) { Data($0) }) { error in
            check(error == ECONNREFUSED, "refused connection, got \(error)")
            close(fd)
            refused.signal()
        }
        check(refused.wait(timeout: .now() + 5) == .success, "connect finishes")
        print("PASS: split proxy sockets wait without holding threads and send everything")
    }
}
