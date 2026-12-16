import Darwin
import Foundation

/// Sub-millisecond persistent TCP_NODELAY input bridge injecting touch and key events directly
/// into the guest kernel's authentic `uinput` touchscreen (`sec_touchscreen`/`fts`) and keys.
public final class DirectInputClient: @unchecked Sendable {
    public enum PacketType: UInt16 {
        case noop = 0
        case touchDown = 1
        case touchMove = 2
        case touchUp = 3
        case keyDown = 4
        case keyUp = 5
        case keyTap = 6
    }

    private static let packetMagic: UInt32 = 0x4D44_494E // 'MDIN'
    private let port: UInt16
    private let lock = NSLock()
    private var fd: Int32 = -1
    private var lastConnectAttempt: TimeInterval = 0

    public init(port: UInt16) {
        self.port = port
    }

    deinit {
        disconnect()
    }

    /// Pre-establishes and verifies the persistent TCP_NODELAY link in the background so the very
    /// first touch or key press has zero handshake delay.
    @discardableResult
    public func prewarm() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return ensureLiveConnectionLocked()
    }

    public func disconnect() {
        lock.lock()
        let cur = fd
        fd = -1
        lock.unlock()
        if cur >= 0 {
            _ = shutdown(cur, SHUT_RDWR)
            _ = close(cur)
        }
    }

    @discardableResult
    public func sendTouchDown(x: Int, y: Int, slot: UInt16 = 0) -> Bool {
        sendPacket(type: .touchDown, slot: slot, arg1: Int32(clamping: x), arg2: Int32(clamping: y))
    }

    @discardableResult
    public func sendTouchMove(x: Int, y: Int, slot: UInt16 = 0) -> Bool {
        sendPacket(type: .touchMove, slot: slot, arg1: Int32(clamping: x), arg2: Int32(clamping: y))
    }

    @discardableResult
    public func sendTouchUp(slot: UInt16 = 0) -> Bool {
        sendPacket(type: .touchUp, slot: slot, arg1: 0, arg2: 0)
    }

    @discardableResult
    public func sendLinuxKeyTap(code: Int32) -> Bool {
        sendPacket(type: .keyTap, slot: 0, arg1: code, arg2: 0)
    }

    private func sendPacket(type: PacketType, slot: UInt16, arg1: Int32, arg2: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        guard ensureLiveConnectionLocked() else {
            return false
        }

        if writePacketLocked(fd: fd, type: type, slot: slot, arg1: arg1, arg2: arg2) {
            return true
        }

        // Socket died mid-flight (e.g. VM rebooted): close and retry once cleanly.
        _ = close(fd)
        fd = -1
        lastConnectAttempt = 0
        guard ensureLiveConnectionLocked() else {
            return false
        }
        return writePacketLocked(fd: fd, type: type, slot: slot, arg1: arg1, arg2: arg2)
    }

    private func ensureLiveConnectionLocked() -> Bool {
        if fd >= 0 {
            if isSocketHealthy(fd) {
                return true
            }
            _ = close(fd)
            fd = -1
        }
        let now = Date().timeIntervalSinceReferenceDate
        if now - lastConnectAttempt < 1.0 {
            return false
        }
        lastConnectAttempt = now
        let newFD = connectLocalhost(port: port)
        guard newFD >= 0 else {
            return false
        }
        // QEMU SLIRP hostfwd completes host-side TCP connect() before reaching the guest port.
        // Send a 16-byte NOOP ping and wait 25ms for any RST/FIN to verify the guest daemon is
        // genuinely listening on :5556 (otherwise fall back to ADB instead of dropping clicks).
        guard writePacketLocked(fd: newFD, type: .noop, slot: 0, arg1: 0, arg2: 0),
              verifyPeerRemainsOpen(newFD, timeoutMs: 25) else {
            _ = close(newFD)
            return false
        }
        fd = newFD
        return true
    }

    private func isSocketHealthy(_ sock: Int32) -> Bool {
        var pfd = pollfd(fd: sock, events: Int16(POLLIN), revents: 0)
        let ready = poll(&pfd, 1, 0)
        if ready < 0 { return false }
        if (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
            return false
        }
        if (pfd.revents & Int16(POLLIN)) != 0 {
            var byte: UInt8 = 0
            let n = recv(sock, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
            if n <= 0 {
                return false
            }
        }
        return true
    }

    private func verifyPeerRemainsOpen(_ sock: Int32, timeoutMs: Int32) -> Bool {
        var pfd = pollfd(fd: sock, events: Int16(POLLIN), revents: 0)
        let ready = poll(&pfd, 1, timeoutMs)
        if ready < 0 { return false }
        if ready == 0 {
            // Connection stayed open cleanly for the entire probe window.
            return true
        }
        if (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
            return false
        }
        if (pfd.revents & Int16(POLLIN)) != 0 {
            var byte: UInt8 = 0
            let n = recv(sock, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
            return n > 0
        }
        return true
    }

    private func writePacketLocked(fd sock: Int32, type: PacketType, slot: UInt16, arg1: Int32, arg2: Int32) -> Bool {
        var raw = [UInt8](repeating: 0, count: 16)
        writeU32LE(Self.packetMagic, into: &raw, at: 0)
        writeU16LE(type.rawValue, into: &raw, at: 4)
        writeU16LE(slot, into: &raw, at: 6)
        writeU32LE(UInt32(bitPattern: arg1), into: &raw, at: 8)
        writeU32LE(UInt32(bitPattern: arg2), into: &raw, at: 12)

        var offset = 0
        while offset < 16 {
            let n = raw.withUnsafeBytes { ptr -> ssize_t in
                guard let base = ptr.baseAddress else { return -1 }
                return send(sock, base.advanced(by: offset), 16 - offset, 0)
            }
            if n > 0 {
                offset += n
            } else if n < 0 && errno == EINTR {
                continue
            } else {
                return false
            }
        }
        return true
    }

    private func connectLocalhost(port: UInt16) -> Int32 {
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return -1 }

        var one: Int32 = 1
        _ = setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))

        // Short 200ms connect timeout via non-blocking connect + poll so UI never stalls if VM lacks bridge.
        let flags = fcntl(sock, F_GETFL, 0)
        _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                connect(sock, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res != 0 {
            if errno != EINPROGRESS {
                _ = close(sock)
                return -1
            }
            var pfd = pollfd(fd: sock, events: Int16(POLLOUT), revents: 0)
            let ready = poll(&pfd, 1, 200)
            if ready <= 0 {
                _ = close(sock)
                return -1
            }
            var soErr: Int32 = 0
            var soLen = socklen_t(MemoryLayout<Int32>.size)
            _ = getsockopt(sock, SOL_SOCKET, SO_ERROR, &soErr, &soLen)
            if soErr != 0 {
                _ = close(sock)
                return -1
            }
        }

        _ = fcntl(sock, F_SETFL, flags)
        return sock
    }

    private func writeU16LE(_ v: UInt16, into buf: inout [UInt8], at offset: Int) {
        buf[offset] = UInt8(v & 0xFF)
        buf[offset + 1] = UInt8((v >> 8) & 0xFF)
    }

    private func writeU32LE(_ v: UInt32, into buf: inout [UInt8], at offset: Int) {
        buf[offset] = UInt8(v & 0xFF)
        buf[offset + 1] = UInt8((v >> 8) & 0xFF)
        buf[offset + 2] = UInt8((v >> 16) & 0xFF)
        buf[offset + 3] = UInt8((v >> 24) & 0xFF)
    }
}
