import Foundation
import MadDroidDomain

public struct DeviceTreeCompiler: Sendable {
    private static let expectedFDTMagicBigEndian: UInt32 = 0xD00DFEED

    private let dtcExecutable: URL
    private let executor: ProcessExecuting

    public init(dtcExecutable: URL, executor: ProcessExecuting) {
        self.dtcExecutable = dtcExecutable
        self.executor = executor
    }

    public func compile(dtsSourceURL: URL, outputDTBURL: URL) async throws {
        guard FileManager.default.fileExists(atPath: dtsSourceURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: dtsSourceURL.lastPathComponent,
                expectedPath: dtsSourceURL.path
            )
        }

        _ = try await executor.run(
            executableURL: dtcExecutable,
            arguments: [
                "-I", "dts",
                "-O", "dtb",
                "-o", outputDTBURL.path,
                dtsSourceURL.path
            ],
            environment: [:],
            workingDirectory: nil
        )

        try verifyCompiledDTBMagic(at: outputDTBURL)
    }

    public func decompile(dtbURL: URL, outputDTSURL: URL) async throws {
        guard FileManager.default.fileExists(atPath: dtbURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: dtbURL.lastPathComponent,
                expectedPath: dtbURL.path
            )
        }

        try verifyCompiledDTBMagic(at: dtbURL)

        _ = try await executor.run(
            executableURL: dtcExecutable,
            arguments: [
                "-I", "dtb",
                "-O", "dts",
                "-o", outputDTSURL.path,
                dtbURL.path
            ],
            environment: [:],
            workingDirectory: nil
        )
    }

    public func verifyCompiledDTBMagic(at dtbURL: URL) throws {
        let data: Data
        do {
            data = try Data(contentsOf: dtbURL)
        } catch {
            throw MadDroidError.ioFailure(
                path: dtbURL.path,
                operation: "read_compiled_dtb",
                reason: error.localizedDescription
            )
        }

        guard data.count >= 4 else {
            throw MadDroidError.invalidDeviceTreeBlob(path: dtbURL.path, observedMagicHex: "0x0")
        }

        let magic = (UInt32(data[0]) << 24)
            | (UInt32(data[1]) << 16)
            | (UInt32(data[2]) << 8)
            | UInt32(data[3])

        guard magic == Self.expectedFDTMagicBigEndian else {
            throw MadDroidError.invalidDeviceTreeBlob(
                path: dtbURL.path,
                observedMagicHex: String(format: "0x%08X", magic)
            )
        }
    }
}
