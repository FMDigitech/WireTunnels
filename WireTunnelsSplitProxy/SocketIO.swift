import Foundation

// Sockets are waited on with dispatch sources, never with a blocking call: GCD stops at about
// 64 blocked threads, and a browser alone keeps more connections than that open.

/// Runs `then` once, when `fd` can be read (or written). `then` may close `fd`: it runs only
/// after the source has let go of it.
@discardableResult
func whenReady(_ fd: Int32, forWriting: Bool = false, _ then: @escaping () -> Void) -> DispatchSourceProtocol {
    let source: DispatchSourceProtocol
    if forWriting {
        source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: .global())
    } else {
        source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .global())
    }
    source.setEventHandler { source.cancel() }
    source.setCancelHandler(handler: then)
    source.resume()
    return source
}

/// Makes `fd` non-blocking and connects it. `then` gets 0 or the errno.
func connectSocket(_ fd: Int32, to address: Data, then: @escaping (Int32) -> Void) {
    _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
    let result = address.withUnsafeBytes {
        connect(fd, $0.baseAddress!.assumingMemoryBound(to: sockaddr.self), socklen_t($0.count))
    }
    if result == 0 { return then(0) }
    let code = errno
    guard code == EINPROGRESS else { return then(code) }
    whenReady(fd, forWriting: true) {
        var error: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
        then(error)
    }
}

/// Writes all of `data` to a non-blocking `fd`, then calls `then` with whether it got through.
func sendAll(_ fd: Int32, _ data: Data, from start: Int = 0, then: @escaping (Bool) -> Void) {
    var offset = start
    while offset < data.count {
        let sent = data.withUnsafeBytes { send(fd, $0.baseAddress! + offset, $0.count - offset, 0) }
        if sent > 0 { offset += sent; continue }
        guard sent < 0, errno == EAGAIN else { return then(false) }
        whenReady(fd, forWriting: true) { sendAll(fd, data, from: offset, then: then) }
        return
    }
    then(true)
}
