import Foundation
import MadDroidDomain

public struct KernelBannerComponents: Sendable, Equatable {
    public static let utsFieldCapacityBytes = 65
    public static let utsMaxStringLengthBytes = 64

    public let release: String
    public let utsVersionTimestamp: String
    public let fullLinuxBanner: String
    public let procBannerFormat: String

    public init(kernelRelease: String, kernelVersionString: String) throws {
        let trimmedRelease = kernelRelease.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedRelease.isEmpty else {
            throw MadDroidError.invalidConfiguration(
                field: "soc.kernelRelease",
                reason: "Kernel release string must not be empty"
            )
        }
        guard trimmedRelease.utf8.count <= Self.utsMaxStringLengthBytes else {
            throw MadDroidError.kernelPatchOverflow(
                slotBytes: Self.utsMaxStringLengthBytes,
                replacementBytes: trimmedRelease.utf8.count
            )
        }

        let trimmedBanner = kernelVersionString.trimmingCharacters(in: .whitespacesAndNewlines)
        let expectedPrefix = "Linux version \(trimmedRelease) "
        guard trimmedBanner.hasPrefix(expectedPrefix) else {
            throw MadDroidError.invalidConfiguration(
                field: "soc.kernelVersionString",
                reason: "Kernel version string must start with '\(expectedPrefix)'"
            )
        }

        let afterReleaseIndex = trimmedBanner.index(trimmedBanner.startIndex, offsetBy: expectedPrefix.count)
        guard let hashIndex = trimmedBanner[afterReleaseIndex...].firstIndex(of: "#") else {
            throw MadDroidError.invalidConfiguration(
                field: "soc.kernelVersionString",
                reason: "Kernel version string must contain UTS version timestamp starting with '#'"
            )
        }

        let middle = trimmedBanner[afterReleaseIndex..<hashIndex].trimmingCharacters(in: .whitespaces)
        guard !middle.isEmpty else {
            throw MadDroidError.invalidConfiguration(
                field: "soc.kernelVersionString",
                reason: "Kernel compiler/build-host metadata between release and '#' must not be empty"
            )
        }

        let timestamp = String(trimmedBanner[hashIndex...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard timestamp.utf8.count <= Self.utsMaxStringLengthBytes else {
            throw MadDroidError.kernelPatchOverflow(
                slotBytes: Self.utsMaxStringLengthBytes,
                replacementBytes: timestamp.utf8.count
            )
        }

        self.release = trimmedRelease
        self.utsVersionTimestamp = timestamp
        self.fullLinuxBanner = trimmedBanner + "\n"
        self.procBannerFormat = "%s version %s \(middle) %s\n"
    }
}
