import Foundation

public struct KernelArtifactManifest: Codable, Sendable, Equatable {
    public let profileID: String
    public let apiLevel: AndroidAPILevel
    public let stealthLevel: StealthLevel
    public let kernelRelease: String
    public let kernelImageSHA256: String
    public let stealthRamdiskSHA256: String
    public let deviceTreeBlobSHA256: String
    public let keyboxSHA256: String?
    public let generatedAt: Date

    public init(
        profileID: String,
        apiLevel: AndroidAPILevel,
        stealthLevel: StealthLevel,
        kernelRelease: String,
        kernelImageSHA256: String,
        stealthRamdiskSHA256: String,
        deviceTreeBlobSHA256: String,
        keyboxSHA256: String?,
        generatedAt: Date
    ) {
        self.profileID = profileID
        self.apiLevel = apiLevel
        self.stealthLevel = stealthLevel
        self.kernelRelease = kernelRelease
        self.kernelImageSHA256 = kernelImageSHA256
        self.stealthRamdiskSHA256 = stealthRamdiskSHA256
        self.deviceTreeBlobSHA256 = deviceTreeBlobSHA256
        self.keyboxSHA256 = keyboxSHA256
        self.generatedAt = generatedAt
    }
}

public struct KernelArtifactBundle: Sendable, Equatable {
    public let patchedKernelImageURL: URL
    public let stealthRamdiskURL: URL
    public let deviceTreeSourceURL: URL
    public let deviceTreeBlobURL: URL
    public let manifestURL: URL
    public let manifest: KernelArtifactManifest
    public let bakedSystemDirectoryURL: URL?

    public init(
        patchedKernelImageURL: URL,
        stealthRamdiskURL: URL,
        deviceTreeSourceURL: URL,
        deviceTreeBlobURL: URL,
        manifestURL: URL,
        manifest: KernelArtifactManifest,
        bakedSystemDirectoryURL: URL? = nil
    ) {
        self.patchedKernelImageURL = patchedKernelImageURL
        self.stealthRamdiskURL = stealthRamdiskURL
        self.deviceTreeSourceURL = deviceTreeSourceURL
        self.deviceTreeBlobURL = deviceTreeBlobURL
        self.manifestURL = manifestURL
        self.manifest = manifest
        self.bakedSystemDirectoryURL = bakedSystemDirectoryURL
    }
}

public struct KeyboxAttestationInfo: Codable, Sendable, Equatable {
    public let deviceID: String
    public let ecdsaCertificateCount: Int
    public let rsaCertificateCount: Int
    public let sha256Digest: String

    public init(
        deviceID: String,
        ecdsaCertificateCount: Int,
        rsaCertificateCount: Int,
        sha256Digest: String
    ) {
        self.deviceID = deviceID
        self.ecdsaCertificateCount = ecdsaCertificateCount
        self.rsaCertificateCount = rsaCertificateCount
        self.sha256Digest = sha256Digest
    }
}

public protocol KernelBootArtifactBuilding: Sendable {
    func buildBootArtifacts(
        instance: VirtualMachineInstance,
        profile: DeviceProfile
    ) async throws -> KernelArtifactBundle
}
