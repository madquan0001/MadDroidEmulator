import Foundation
import MadDroidDomain

public struct QCow2DiskManager: Sendable {
    private let qemuImgExecutable: URL
    private let executor: ProcessExecuting

    public init(qemuImgExecutable: URL, executor: ProcessExecuting) {
        self.qemuImgExecutable = qemuImgExecutable
        self.executor = executor
    }

    public func createEmptyDisk(at destinationURL: URL, sizeGigabytes: Int) async throws {
        guard sizeGigabytes > 0 else {
            throw MadDroidError.invalidConfiguration(
                field: "sizeGigabytes",
                reason: "Disk size must be strictly positive"
            )
        }
        _ = try await executor.run(
            executableURL: qemuImgExecutable,
            arguments: ["create", "-f", "qcow2", destinationURL.path, "\(sizeGigabytes)G"],
            environment: [:],
            workingDirectory: nil
        )
    }

    public func createCopyOnWriteClone(backingFileURL: URL, destinationURL: URL) async throws {
        guard FileManager.default.fileExists(atPath: backingFileURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: backingFileURL.lastPathComponent,
                expectedPath: backingFileURL.path
            )
        }
        _ = try await executor.run(
            executableURL: qemuImgExecutable,
            arguments: [
                "create",
                "-f", "qcow2",
                "-F", "qcow2",
                "-b", backingFileURL.path,
                destinationURL.path
            ],
            environment: [:],
            workingDirectory: nil
        )
    }

    public func compactDisk(at sourceURL: URL) async throws {
        guard FileManager.default.fileExists(atPath: sourceURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: sourceURL.lastPathComponent,
                expectedPath: sourceURL.path
            )
        }
        let compactedURL = sourceURL.appendingPathExtension("compacted")
        _ = try await executor.run(
            executableURL: qemuImgExecutable,
            arguments: ["convert", "-O", "qcow2", sourceURL.path, compactedURL.path],
            environment: [:],
            workingDirectory: nil
        )
        do {
            _ = try FileManager.default.replaceItemAt(sourceURL, withItemAt: compactedURL)
        } catch {
            throw MadDroidError.ioFailure(
                path: sourceURL.path,
                operation: "replace_compacted_qcow2",
                reason: error.localizedDescription
            )
        }
    }
}
