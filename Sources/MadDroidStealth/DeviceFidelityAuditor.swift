import Foundation
import MadDroidDomain

private struct RawGuestAuditReport: Decodable {
    let profileID: String
    let checks: [AuditCheckResult]
}

public struct DeviceFidelityAuditor: DeviceAuditing {
    private let hostEnvironment: HostEnvironment
    private let guestBridge: GuestBridge
    private let payloadGenerator: StealthPayloadGenerator

    public init(
        hostEnvironment: HostEnvironment,
        guestBridge: GuestBridge,
        payloadGenerator: StealthPayloadGenerator = StealthPayloadGenerator()
    ) {
        self.hostEnvironment = hostEnvironment
        self.guestBridge = guestBridge
        self.payloadGenerator = payloadGenerator
    }

    public func runAudit(instance: VirtualMachineInstance, profile: DeviceProfile) async throws -> AuditReport {
        let files = try payloadGenerator.generatePayload(instance: instance, profile: profile)
        let auditBinaryURL = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent("maddroid-audit")
        guard FileManager.default.fileExists(atPath: auditBinaryURL.path) else {
            throw MadDroidError.missingRequiredBinary(
                binaryName: "maddroid-audit",
                searchedPath: auditBinaryURL.path
            )
        }

        // Ephemeral audit directory: pushed on demand and wiped immediately after collecting JSON
        // so zero tooling artifacts ever persist in /data/local/tmp on the guest.
        let serial = instance.adbSerial
        let tempDir = "/data/local/tmp/.chk_\(UUID().uuidString.prefix(8).lowercased())"
        _ = try await guestBridge.executeShell(serial: serial, command: "rm -rf /data/local/tmp/.chk_* && mkdir -p \(tempDir)")

        do {
            try await guestBridge.pushFile(serial: serial, localURL: auditBinaryURL, remotePath: "\(tempDir)/check")
            try await guestBridge.pushFile(serial: serial, localURL: files.auditExpectationFile, remotePath: "\(tempDir)/expected.json")
            try await guestBridge.pushFile(serial: serial, localURL: files.gpuSpoofFile, remotePath: "\(tempDir)/gpu.json")
            _ = try await guestBridge.executeShell(serial: serial, command: "chmod 755 \(tempDir)/check")
            let rawJSON = try await guestBridge.executeShell(
                serial: serial,
                command: "\(tempDir)/check --expected \(tempDir)/expected.json --gpu-config \(tempDir)/gpu.json"
            )
            _ = try? await guestBridge.executeShell(serial: serial, command: "rm -rf /data/local/tmp/.chk_*")
            return try parseGuestAuditJSON(rawJSON, vmID: instance.id)
        } catch {
            _ = try? await guestBridge.executeShell(serial: serial, command: "rm -rf /data/local/tmp/.chk_*")
            throw error
        }
    }

    public func parseGuestAuditJSON(_ rawJSON: String, vmID: UUID) throws -> AuditReport {
        guard let startIndex = rawJSON.firstIndex(of: "{"),
              let endIndex = rawJSON.lastIndex(of: "}") else {
            throw MadDroidError.auditExecutionFailed(
                vmID: vmID,
                reason: "Guest audit binary did not emit a valid JSON object: \(rawJSON)"
            )
        }

        let jsonSlice = String(rawJSON[startIndex...endIndex])
        guard let data = jsonSlice.data(using: .utf8) else {
            throw MadDroidError.auditExecutionFailed(
                vmID: vmID,
                reason: "Failed to convert guest audit output to UTF-8 data"
            )
        }

        let decoded: RawGuestAuditReport
        do {
            decoded = try JSONDecoder().decode(RawGuestAuditReport.self, from: data)
        } catch {
            throw MadDroidError.decodingFailure(
                typeName: "RawGuestAuditReport",
                reason: error.localizedDescription
            )
        }

        return AuditReport(
            vmID: vmID,
            profileID: decoded.profileID,
            generatedAt: Date(),
            checks: decoded.checks
        )
    }
}
