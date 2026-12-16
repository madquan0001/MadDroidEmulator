import Foundation

public struct ProcessExecutionResult: Sendable, Equatable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String, stderr: String) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }
}

public protocol ProcessExecuting: Sendable {
    func run(
        executableURL: URL,
        arguments: [String],
        environment: [String: String],
        workingDirectory: URL?
    ) async throws -> ProcessExecutionResult

    func runRawData(
        executableURL: URL,
        arguments: [String],
        environment: [String: String]
    ) async throws -> Data
}
