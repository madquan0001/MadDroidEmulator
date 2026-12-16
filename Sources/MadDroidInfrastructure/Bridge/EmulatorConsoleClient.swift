import Foundation
import MadDroidDomain
import Network

public struct EmulatorConsoleClient: Sendable {
    private let authTokenURL: URL

    public init(authTokenURL: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".emulator_console_auth_token")) {
        self.authTokenURL = authTokenURL
    }

    public func sendCommands(_ commands: [String], toConsolePort port: UInt16) async throws -> String {
        guard FileManager.default.fileExists(atPath: authTokenURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: ".emulator_console_auth_token",
                expectedPath: authTokenURL.path
            )
        }
        let token = try String(contentsOf: authTokenURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !token.isEmpty else {
            throw MadDroidError.consoleProtocolError(port: port, reason: "Auth token file is empty")
        }

        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw MadDroidError.consoleProtocolError(port: port, reason: "Invalid TCP port")
        }

        let payloadLines = ["auth \(token)"] + commands + ["quit"]
        let payloadData = Data((payloadLines.joined(separator: "\r\n") + "\r\n").utf8)

        return try await withCheckedThrowingContinuation { continuation in
            let connection = NWConnection(host: NWEndpoint.Host("127.0.0.1"), port: nwPort, using: .tcp)
            let queue = DispatchQueue(label: "maddroid.console.\(port)")
            let resumed = LockedFlag()

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: payloadData, completion: .contentProcessed { sendError in
                        if let sendError {
                            if resumed.markOnce() {
                                connection.cancel()
                                continuation.resume(
                                    throwing: MadDroidError.consoleProtocolError(
                                        port: port,
                                        reason: sendError.localizedDescription
                                    )
                                )
                            }
                            return
                        }
                        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, recvError in
                            connection.cancel()
                            if let recvError {
                                if resumed.markOnce() {
                                    continuation.resume(
                                        throwing: MadDroidError.consoleProtocolError(
                                            port: port,
                                            reason: recvError.localizedDescription
                                        )
                                    )
                                }
                                return
                            }
                            let responseText: String
                            if let data {
                                responseText = String(decoding: data, as: UTF8.self)
                            } else {
                                responseText = ""
                            }
                            if resumed.markOnce() {
                                continuation.resume(returning: responseText)
                            }
                        }
                    })
                case let .failed(error):
                    if resumed.markOnce() {
                        connection.cancel()
                        continuation.resume(
                            throwing: MadDroidError.consoleProtocolError(
                                port: port,
                                reason: error.localizedDescription
                            )
                        )
                    }
                case .cancelled:
                    break
                default:
                    break
                }
            }

            connection.start(queue: queue)
        }
    }
}

private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false

    func markOnce() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if flag { return false }
        flag = true
        return true
    }
}
