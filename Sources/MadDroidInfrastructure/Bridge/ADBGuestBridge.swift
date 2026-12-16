import Foundation
import MadDroidDomain

private final class SerialAliasCache: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String: (resolved: String, expiresAt: TimeInterval)] = [:]

    func lookup(_ key: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        let now = Date().timeIntervalSinceReferenceDate
        if let entry = entries[key], entry.expiresAt > now {
            return entry.resolved
        }
        return nil
    }

    func store(_ key: String, resolved: String, ttlSeconds: TimeInterval = 5.0) {
        lock.lock()
        defer { lock.unlock() }
        entries[key] = (resolved, Date().timeIntervalSinceReferenceDate + ttlSeconds)
    }

    func invalidate(_ key: String) {
        lock.lock()
        defer { lock.unlock() }
        entries.removeValue(forKey: key)
    }
}

public struct ADBGuestBridge: GuestBridge {
    private let adbExecutable: URL
    private let executor: ProcessExecuting
    private let serialCache = SerialAliasCache()

    public init(adbExecutable: URL, executor: ProcessExecuting) {
        self.adbExecutable = adbExecutable
        self.executor = executor
    }

    public func waitUntilBootCompleted(serial: String, timeoutSeconds: Int) async throws {
        guard timeoutSeconds > 0 else {
            throw MadDroidError.invalidConfiguration(field: "timeoutSeconds", reason: "Timeout must be positive")
        }

        let deadline = Date().addingTimeInterval(TimeInterval(timeoutSeconds))
        while Date() < deadline {
            if let result = try? await executeShell(serial: serial, command: "getprop sys.boot_completed"),
               result.trimmingCharacters(in: .whitespacesAndNewlines) == "1" {
                return
            }
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }

        throw MadDroidError.guestCommandFailed(
            serial: serial,
            command: "wait_boot_completed",
            reason: "Android guest did not complete boot within \(timeoutSeconds)s"
        )
    }

    public func executeShell(serial: String, command: String) async throws -> String {
        let resolved = await resolveActiveSerial(for: serial)
        let result = try await executor.run(
            executableURL: adbExecutable,
            arguments: ["-s", resolved, "shell", command],
            environment: [:],
            workingDirectory: nil
        )
        return result.stdout
    }

    public func pushFile(serial: String, localURL: URL, remotePath: String) async throws {
        guard FileManager.default.fileExists(atPath: localURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: localURL.lastPathComponent,
                expectedPath: localURL.path
            )
        }
        let resolved = await resolveActiveSerial(for: serial)
        _ = try await executor.run(
            executableURL: adbExecutable,
            arguments: ["-s", resolved, "push", localURL.path, remotePath],
            environment: [:],
            workingDirectory: nil
        )
    }

    public func pullFile(serial: String, remotePath: String, localURL: URL) async throws {
        let resolved = await resolveActiveSerial(for: serial)
        _ = try await executor.run(
            executableURL: adbExecutable,
            arguments: ["-s", resolved, "pull", remotePath, localURL.path],
            environment: [:],
            workingDirectory: nil
        )
    }

    public func installAPK(serial: String, apkURL: URL) async throws {
        guard FileManager.default.fileExists(atPath: apkURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: apkURL.lastPathComponent,
                expectedPath: apkURL.path
            )
        }
        let resolved = await resolveActiveSerial(for: serial)
        _ = try await executor.run(
            executableURL: adbExecutable,
            arguments: ["-s", resolved, "install", "-r", apkURL.path],
            environment: [:],
            workingDirectory: nil
        )
    }

    public func capturePNGScreenshot(serial: String) async throws -> Data {
        let resolved = await resolveActiveSerial(for: serial)
        return try await executor.runRawData(
            executableURL: adbExecutable,
            arguments: ["-s", resolved, "exec-out", "screencap", "-p"],
            environment: [:]
        )
    }

    /// Resolves ADB's live transport serial for local TCP ports (e.g. `127.0.0.1:5563` may be
    /// auto-registered by adb server as `emulator-5562` once the odd emulator port scan runs).
    private func resolveActiveSerial(for serial: String) async -> String {
        guard serial.hasPrefix("127.0.0.1:"),
              let port = Int(serial.dropFirst("127.0.0.1:".count)),
              port >= 5555,
              port % 2 == 1 else {
            return serial
        }
        if let cached = serialCache.lookup(serial) {
            return cached
        }
        let emulatorAlias = "emulator-\(port - 1)"
        guard let listed = try? await executor.run(
            executableURL: adbExecutable,
            arguments: ["devices"],
            environment: [:],
            workingDirectory: nil
        ) else {
            return serial
        }
        var hasTCP = false
        var hasEmulatorAlias = false
        for rawLine in listed.stdout.split(separator: "\n") {
            let parts = rawLine.split(whereSeparator: { $0 == "\t" || $0 == " " })
            guard parts.count >= 2, parts[1] == "device" else { continue }
            if parts[0] == serial {
                hasTCP = true
            } else if parts[0] == emulatorAlias {
                hasEmulatorAlias = true
            }
        }
        let resolved: String
        if hasTCP {
            resolved = serial
        } else if hasEmulatorAlias {
            resolved = emulatorAlias
        } else {
            resolved = serial
        }
        serialCache.store(serial, resolved: resolved)
        return resolved
    }

    public func sendKeyEvent(serial: String, androidKeyCode: Int) async throws {
        _ = try await executeShell(serial: serial, command: "input keyevent \(androidKeyCode)")
    }

    public func sendTap(serial: String, x: Int, y: Int) async throws {
        _ = try await executeShell(serial: serial, command: "input tap \(x) \(y)")
    }

    public func sendSwipe(
        serial: String,
        startX: Int,
        startY: Int,
        endX: Int,
        endY: Int,
        durationMilliseconds: Int
    ) async throws {
        _ = try await executeShell(
            serial: serial,
            command: "input swipe \(startX) \(startY) \(endX) \(endY) \(durationMilliseconds)"
        )
    }
}
