import Darwin
import Foundation
import MadDroidDomain

public struct RuntimePIDStore: Sendable {
    private static let pidFileName = "runtime.pid"

    public init() {}

    public func write(pid: Int32, in bundleDirectory: URL) throws {
        let url = bundleDirectory.appendingPathComponent(Self.pidFileName)
        do {
            try Data("\(pid)\n".utf8).write(to: url, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(
                path: url.path,
                operation: "write_runtime_pid",
                reason: error.localizedDescription
            )
        }
    }

    public func readAlivePID(in bundleDirectory: URL) -> Int32? {
        let url = bundleDirectory.appendingPathComponent(Self.pidFileName)
        guard FileManager.default.fileExists(atPath: url.path),
              let raw = try? String(contentsOf: url, encoding: .utf8),
              let pid = Int32(raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              pid > 0 else {
            return nil
        }
        if kill(pid, 0) == 0 || errno == EPERM {
            return pid
        }
        try? FileManager.default.removeItem(at: url)
        return nil
    }

    public func clear(in bundleDirectory: URL) {
        let url = bundleDirectory.appendingPathComponent(Self.pidFileName)
        try? FileManager.default.removeItem(at: url)
    }
}
