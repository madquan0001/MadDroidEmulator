import Darwin
import Foundation
import MadDroidDomain

public enum QMPCommandKind: String, Sendable {
    case capabilities = "qmp_capabilities"
    case queryStatus = "query-status"
    case systemPowerdown = "system_powerdown"
    case quit = "quit"
}

public struct QMPControlClient: Sendable {
    public init() {}

    public func execute(command: QMPCommandKind, socketPath: String) throws -> String {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw MadDroidError.qmpProtocolError(
                socketPath: socketPath,
                reason: "Failed to create AF_UNIX socket: errno=\(errno)"
            )
        }
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxLen else {
            throw MadDroidError.qmpProtocolError(
                socketPath: socketPath,
                reason: "Socket path length \(pathBytes.count) exceeds sun_path capacity \(maxLen)"
            )
        }

        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: UInt8.self, capacity: maxLen) { buffer in
                for index in 0..<pathBytes.count {
                    buffer[index] = pathBytes[index]
                }
                buffer[pathBytes.count] = 0
            }
        }

        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectResult == 0 else {
            throw MadDroidError.qmpProtocolError(
                socketPath: socketPath,
                reason: "connect() failed with errno=\(errno)"
            )
        }

        // Read QMP greeting
        _ = try readLine(fd: fd, socketPath: socketPath)

        // Negotiate capabilities first per QMP protocol specification
        try writeLine("{\"execute\":\"qmp_capabilities\"}\r\n", fd: fd, socketPath: socketPath)
        let capResponse = try readLine(fd: fd, socketPath: socketPath)
        if command == .capabilities {
            return capResponse
        }

        try writeLine("{\"execute\":\"\(command.rawValue)\"}\r\n", fd: fd, socketPath: socketPath)
        return try readLine(fd: fd, socketPath: socketPath)
    }

    private func writeLine(_ text: String, fd: Int32, socketPath: String) throws {
        let data = Data(text.utf8)
        let written = data.withUnsafeBytes { rawBuffer -> Int in
            guard let base = rawBuffer.baseAddress else { return -1 }
            return write(fd, base, data.count)
        }
        guard written == data.count else {
            throw MadDroidError.qmpProtocolError(
                socketPath: socketPath,
                reason: "Short write (\(written)/\(data.count)) errno=\(errno)"
            )
        }
    }

    private func readLine(fd: Int32, socketPath: String) throws -> String {
        var buffer = Data()
        var byte: UInt8 = 0
        while true {
            let count = read(fd, &byte, 1)
            if count < 0 {
                throw MadDroidError.qmpProtocolError(
                    socketPath: socketPath,
                    reason: "read() failed errno=\(errno)"
                )
            }
            if count == 0 {
                break
            }
            buffer.append(byte)
            if byte == UInt8(ascii: "\n") {
                break
            }
        }
        return String(decoding: buffer, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
