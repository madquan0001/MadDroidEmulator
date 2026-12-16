import Foundation
import MadDroidDomain

public struct FoundationProcessExecutor: ProcessExecuting {
    public init() {}

    public func run(
        executableURL: URL,
        arguments: [String],
        environment: [String: String] = [:],
        workingDirectory: URL? = nil
    ) async throws -> ProcessExecutionResult {
        let output = try await executeCollectingStreams(
            executableURL: executableURL,
            arguments: arguments,
            environment: environment,
            workingDirectory: workingDirectory
        )

        let stdoutText = String(decoding: output.stdoutData, as: UTF8.self)
        let stderrText = String(decoding: output.stderrData, as: UTF8.self)

        if output.exitCode != 0 {
            throw MadDroidError.processExecutionFailed(
                executable: executableURL.path,
                arguments: arguments,
                exitCode: output.exitCode,
                stderr: stderrText.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        }

        return ProcessExecutionResult(
            exitCode: output.exitCode,
            stdout: stdoutText,
            stderr: stderrText
        )
    }

    public func runRawData(
        executableURL: URL,
        arguments: [String],
        environment: [String: String] = [:]
    ) async throws -> Data {
        let output = try await executeCollectingStreams(
            executableURL: executableURL,
            arguments: arguments,
            environment: environment,
            workingDirectory: nil
        )

        if output.exitCode != 0 {
            let stderrText = String(decoding: output.stderrData, as: UTF8.self)
            throw MadDroidError.processExecutionFailed(
                executable: executableURL.path,
                arguments: arguments,
                exitCode: output.exitCode,
                stderr: stderrText.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        }

        return output.stdoutData
    }

    private func executeCollectingStreams(
        executableURL: URL,
        arguments: [String],
        environment: [String: String],
        workingDirectory: URL?
    ) async throws -> RawProcessOutput {
        guard FileManager.default.isExecutableFile(atPath: executableURL.path) else {
            throw MadDroidError.missingRequiredBinary(
                binaryName: executableURL.lastPathComponent,
                searchedPath: executableURL.path
            )
        }

        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = executableURL
                process.arguments = arguments
                if let workingDirectory {
                    process.currentDirectoryURL = workingDirectory
                }
                if !environment.isEmpty {
                    var merged = ProcessInfo.processInfo.environment
                    for (key, value) in environment {
                        merged[key] = value
                    }
                    process.environment = merged
                }

                let stdoutPipe = Pipe()
                let stderrPipe = Pipe()
                process.standardInput = FileHandle.nullDevice
                process.standardOutput = stdoutPipe
                process.standardError = stderrPipe

                do {
                    try process.run()
                } catch {
                    continuation.resume(
                        throwing: MadDroidError.ioFailure(
                            path: executableURL.path,
                            operation: "launch_process",
                            reason: error.localizedDescription
                        )
                    )
                    return
                }

                let group = DispatchGroup()
                let collector = StreamCollector()

                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                    collector.setStdout(data)
                    group.leave()
                }

                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    let data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                    collector.setStderr(data)
                    group.leave()
                }

                process.waitUntilExit()
                group.wait()

                let result = collector.finalize(exitCode: process.terminationStatus)
                continuation.resume(returning: result)
            }
        }
    }
}

private struct RawProcessOutput: Sendable {
    let exitCode: Int32
    let stdoutData: Data
    let stderrData: Data
}

private final class StreamCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var stdoutData = Data()
    private var stderrData = Data()

    func setStdout(_ data: Data) {
        lock.lock()
        stdoutData = data
        lock.unlock()
    }

    func setStderr(_ data: Data) {
        lock.lock()
        stderrData = data
        lock.unlock()
    }

    func finalize(exitCode: Int32) -> RawProcessOutput {
        lock.lock()
        defer { lock.unlock() }
        return RawProcessOutput(exitCode: exitCode, stdoutData: stdoutData, stderrData: stderrData)
    }
}
