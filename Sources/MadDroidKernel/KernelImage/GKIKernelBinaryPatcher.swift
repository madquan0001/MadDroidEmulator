import Foundation
import MadDroidDomain

public struct GKIHardwareProfilePatchContext: Sendable {
    public let stubBinaryURL: URL
    public let profile: DeviceProfile
    public let identity: DeviceIdentity
    public let apiLevel: AndroidAPILevel
    public let maxVirtualCPUs: Int

    public init(
        stubBinaryURL: URL,
        profile: DeviceProfile,
        identity: DeviceIdentity,
        apiLevel: AndroidAPILevel,
        maxVirtualCPUs: Int = 12
    ) {
        self.stubBinaryURL = stubBinaryURL
        self.profile = profile
        self.identity = identity
        self.apiLevel = apiLevel
        self.maxVirtualCPUs = maxVirtualCPUs
    }
}

public struct GKIKernelBinaryPatcher: Sendable {
    private static let bannerPrefix = Data("Linux version ".utf8)
    private static let procBannerPrefix = Data("%s version %s (".utf8)
    private static let utsSysnamePrefix = Data("Linux\0".utf8)
    private static let utsNoneToken = Data("(none)\0".utf8)
    private static let utsArchToken = Data("aarch64\0".utf8)
    private static let utsFieldSize = KernelBannerComponents.utsFieldCapacityBytes
    private static let utsTotalStructBytes = KernelBannerComponents.utsFieldCapacityBytes * 6

    private let gzipExecutable: URL
    private let executor: ProcessExecuting
    private let headerValidator: ARM64KernelHeaderValidator
    private let hardwareProfilePatcher: GKIHardwareProfilePatcher
    private let customKernelStamper: CustomKernelProfileStamper

    public init(
        gzipExecutable: URL,
        executor: ProcessExecuting,
        headerValidator: ARM64KernelHeaderValidator = ARM64KernelHeaderValidator(),
        hardwareProfilePatcher: GKIHardwareProfilePatcher = GKIHardwareProfilePatcher(),
        customKernelStamper: CustomKernelProfileStamper = CustomKernelProfileStamper()
    ) {
        self.gzipExecutable = gzipExecutable
        self.executor = executor
        self.headerValidator = headerValidator
        self.hardwareProfilePatcher = hardwareProfilePatcher
        self.customKernelStamper = customKernelStamper
    }

    public func patchGKIImage(
        sourceKernelGzipURL: URL,
        targetKernelRelease: String,
        targetKernelVersionString: String,
        outputKernelGzipURL: URL,
        hardwareProfileContext: GKIHardwareProfilePatchContext? = nil
    ) async throws {
        guard FileManager.default.fileExists(atPath: sourceKernelGzipURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: sourceKernelGzipURL.lastPathComponent,
                expectedPath: sourceKernelGzipURL.path
            )
        }

        let uncompressedImage = try await executor.runRawData(
            executableURL: gzipExecutable,
            arguments: ["-dc", sourceKernelGzipURL.path],
            environment: [:]
        )

        var patchedImage: Data
        if let hwContext = hardwareProfileContext,
           customKernelStamper.containsProfileDescriptor(in: uncompressedImage) {
            // Stage 5 custom compiled GKI 6.1 kernel: stamp native C maddroid_profile_v5 struct directly!
            patchedImage = uncompressedImage
            _ = try headerValidator.validate(imageData: patchedImage, sourcePath: sourceKernelGzipURL.path)
            _ = try customKernelStamper.stampProfile(
                into: &patchedImage,
                profile: hwContext.profile,
                identity: hwContext.identity,
                apiLevel: hwContext.apiLevel,
                maxVirtualCPUs: hwContext.maxVirtualCPUs
            )
            _ = try headerValidator.validate(imageData: patchedImage, sourcePath: sourceKernelGzipURL.path)
        } else {
            patchedImage = try patchUncompressedImageData(
                uncompressedImage,
                sourcePath: sourceKernelGzipURL.path,
                targetKernelRelease: targetKernelRelease,
                targetKernelVersionString: targetKernelVersionString
            )
            if let hwContext = hardwareProfileContext {
                _ = try hardwareProfilePatcher.applyHardwareProfileEmulation(
                    to: &patchedImage,
                    stubBinaryURL: hwContext.stubBinaryURL,
                    profile: hwContext.profile,
                    identity: hwContext.identity,
                    apiLevel: hwContext.apiLevel
                )
                _ = try headerValidator.validate(imageData: patchedImage, sourcePath: sourceKernelGzipURL.path)
            }
        }

        let tempUncompressedURL = outputKernelGzipURL.deletingPathExtension().appendingPathExtension("raw")
        defer { try? FileManager.default.removeItem(at: tempUncompressedURL) }

        do {
            try patchedImage.write(to: tempUncompressedURL, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(
                path: tempUncompressedURL.path,
                operation: "write_patched_raw_kernel",
                reason: error.localizedDescription
            )
        }

        let compressedData = try await executor.runRawData(
            executableURL: gzipExecutable,
            arguments: ["-9", "-c", tempUncompressedURL.path],
            environment: [:]
        )

        do {
            try compressedData.write(to: outputKernelGzipURL, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(
                path: outputKernelGzipURL.path,
                operation: "write_patched_gzip_kernel",
                reason: error.localizedDescription
            )
        }
    }

    public func patchUncompressedImageData(
        _ originalImage: Data,
        sourcePath: String,
        targetKernelRelease: String,
        targetKernelVersionString: String
    ) throws -> Data {
        _ = try headerValidator.validate(imageData: originalImage, sourcePath: sourcePath)
        let components = try KernelBannerComponents(
            kernelRelease: targetKernelRelease,
            kernelVersionString: targetKernelVersionString
        )

        var mutable = originalImage

        // 1. Patch ALL linux_banner occurrences (GKI 6.1 contains both .rodata and initdata copies)
        let bannerSlots = try locateAllBannerSlots(in: mutable, sourcePath: sourcePath)
        for bannerSlot in bannerSlots {
            try writeNullPaddedString(components.fullLinuxBanner, into: &mutable, slotRange: bannerSlot)
        }

        // 2. Patch linux_proc_banner (/proc/version format string)
        let procBannerSlot = try locateProcBannerSlot(in: mutable, sourcePath: sourcePath)
        try writeNullPaddedString(components.procBannerFormat, into: &mutable, slotRange: procBannerSlot)

        // 3. Patch ALL init_uts_ns.name.{release, version} occurrences (GKI 6.1 keeps two copies:
        //    the initial template and runtime init_uts_ns.name read by uname()).
        //    Deliberately leaves module vermagic untouched so all stock GKI .ko drivers load cleanly.
        let utsBaseOffsets = try locateAllInitUTSNameOffsets(in: mutable, sourcePath: sourcePath)
        for utsBaseOffset in utsBaseOffsets {
            let releaseStart = utsBaseOffset + (Self.utsFieldSize * 2)
            let releaseRange = releaseStart..<(releaseStart + KernelBannerComponents.utsMaxStringLengthBytes)
            try writeNullPaddedString(components.release, into: &mutable, slotRange: releaseRange)
            mutable[releaseStart + KernelBannerComponents.utsMaxStringLengthBytes] = 0

            let versionStart = utsBaseOffset + (Self.utsFieldSize * 3)
            let versionRange = versionStart..<(versionStart + KernelBannerComponents.utsMaxStringLengthBytes)
            try writeNullPaddedString(components.utsVersionTimestamp, into: &mutable, slotRange: versionRange)
            mutable[versionStart + KernelBannerComponents.utsMaxStringLengthBytes] = 0
        }

        _ = try headerValidator.validate(imageData: mutable, sourcePath: sourcePath)
        return mutable
    }

    private func writeNullPaddedString(
        _ string: String,
        into data: inout Data,
        slotRange: Range<Int>
    ) throws {
        let replacementBytes = Data(string.utf8)
        let slotCapacity = slotRange.count
        guard replacementBytes.count <= slotCapacity else {
            throw MadDroidError.kernelPatchOverflow(
                slotBytes: slotCapacity,
                replacementBytes: replacementBytes.count
            )
        }
        var padded = Data(repeating: 0, count: slotCapacity)
        padded.replaceSubrange(0..<replacementBytes.count, with: replacementBytes)
        data.replaceSubrange(slotRange, with: padded)
    }

    private func locateAllBannerSlots(in image: Data, sourcePath: String) throws -> [Range<Int>] {
        var slots: [Range<Int>] = []
        var searchStart = image.startIndex
        while let match = image.range(of: Self.bannerPrefix, in: searchStart..<image.endIndex) {
            let afterPrefix = match.upperBound
            if afterPrefix < image.endIndex,
               image[afterPrefix] >= UInt8(ascii: "4"),
               image[afterPrefix] <= UInt8(ascii: "9") {
                var endIndex = afterPrefix
                while endIndex < image.endIndex && image[endIndex] != 0 {
                    endIndex += 1
                }
                if endIndex > match.lowerBound {
                    slots.append(match.lowerBound..<endIndex)
                    searchStart = endIndex
                    continue
                }
            }
            searchStart = match.upperBound
        }
        guard !slots.isEmpty else {
            throw MadDroidError.kernelBannerSlotNotFound(path: sourcePath)
        }
        return slots
    }

    private func locateProcBannerSlot(in image: Data, sourcePath: String) throws -> Range<Int> {
        guard let match = image.range(of: Self.procBannerPrefix) else {
            throw MadDroidError.kernelBannerSlotNotFound(path: "\(sourcePath)#linux_proc_banner")
        }
        var endIndex = match.upperBound
        while endIndex < image.endIndex && image[endIndex] != 0 {
            endIndex += 1
        }
        guard endIndex > match.lowerBound else {
            throw MadDroidError.kernelBannerSlotNotFound(path: "\(sourcePath)#linux_proc_banner")
        }
        return match.lowerBound..<endIndex
    }

    private func locateAllInitUTSNameOffsets(in image: Data, sourcePath: String) throws -> [Int] {
        var offsets: [Int] = []
        var searchStart = image.startIndex
        while let match = image.range(of: Self.utsSysnamePrefix, in: searchStart..<image.endIndex) {
            let base = match.lowerBound
            if base + Self.utsTotalStructBytes <= image.endIndex,
               matchesInitUTSLayout(image: image, baseOffset: base) {
                offsets.append(base)
                searchStart = base + Self.utsTotalStructBytes
                continue
            }
            searchStart = match.upperBound
        }
        guard !offsets.isEmpty else {
            throw MadDroidError.kernelBannerSlotNotFound(path: "\(sourcePath)#init_uts_ns")
        }
        return offsets
    }

    private func matchesInitUTSLayout(image: Data, baseOffset: Int) -> Bool {
        // field[0]: "Linux\0" followed by zeroes within 65-byte slot
        guard hasZeroTail(image: image, fieldStart: baseOffset, prefix: Self.utsSysnamePrefix) else {
            return false
        }
        // field[1]: "(none)\0" followed by zeroes
        guard hasZeroTail(image: image, fieldStart: baseOffset + Self.utsFieldSize, prefix: Self.utsNoneToken) else {
            return false
        }
        // field[2]: release starts with digit '4'..'9' and contains '.'
        let releaseStart = baseOffset + (Self.utsFieldSize * 2)
        let firstRelByte = image[releaseStart]
        guard firstRelByte >= UInt8(ascii: "4"), firstRelByte <= UInt8(ascii: "9") else {
            return false
        }
        let releaseSlice = image[releaseStart..<(releaseStart + Self.utsFieldSize)]
        guard releaseSlice.contains(UInt8(ascii: ".")) else {
            return false
        }
        // field[3]: version starts with '#'
        let versionStart = baseOffset + (Self.utsFieldSize * 3)
        guard image[versionStart] == UInt8(ascii: "#") else {
            return false
        }
        // field[4]: "aarch64\0" followed by zeroes
        guard hasZeroTail(image: image, fieldStart: baseOffset + (Self.utsFieldSize * 4), prefix: Self.utsArchToken) else {
            return false
        }
        // field[5]: "(none)\0" followed by zeroes
        guard hasZeroTail(image: image, fieldStart: baseOffset + (Self.utsFieldSize * 5), prefix: Self.utsNoneToken) else {
            return false
        }
        return true
    }

    private func hasZeroTail(image: Data, fieldStart: Int, prefix: Data) -> Bool {
        let prefixEnd = fieldStart + prefix.count
        guard prefixEnd <= fieldStart + Self.utsFieldSize else {
            return false
        }
        guard image[fieldStart..<prefixEnd] == prefix else {
            return false
        }
        for idx in prefixEnd..<(fieldStart + Self.utsFieldSize) {
            if image[idx] != 0 {
                return false
            }
        }
        return true
    }
}
