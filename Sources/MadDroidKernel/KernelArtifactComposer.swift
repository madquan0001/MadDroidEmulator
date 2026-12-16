import Foundation
import MadDroidDomain
import MadDroidStealth

public struct KernelArtifactComposer: KernelBootArtifactBuilding {
    private let hostEnvironment: HostEnvironment
    private let executor: ProcessExecuting
    private let payloadGenerator: StealthPayloadGenerator
    private let dtsGenerator: DeviceTreeSourceGenerator
    private let dtbCompiler: DeviceTreeCompiler
    private let kernelPatcher: GKIKernelBinaryPatcher
    private let ramdiskBuilder: StealthRamdiskBuilder
    private let offlineBaker: OfflinePartitionBaker
    private let keyboxValidator: KeyboxXMLValidator
    private let digestCalculator: FileDigestCalculator
    private let enableOfflineSystemBaking: Bool

    public init(
        hostEnvironment: HostEnvironment,
        executor: ProcessExecuting,
        payloadGenerator: StealthPayloadGenerator = StealthPayloadGenerator(),
        dtsGenerator: DeviceTreeSourceGenerator = DeviceTreeSourceGenerator(),
        keyboxValidator: KeyboxXMLValidator = KeyboxXMLValidator(),
        digestCalculator: FileDigestCalculator = FileDigestCalculator(),
        enableOfflineSystemBaking: Bool = true
    ) {
        self.hostEnvironment = hostEnvironment
        self.executor = executor
        self.payloadGenerator = payloadGenerator
        self.dtsGenerator = dtsGenerator
        self.dtbCompiler = DeviceTreeCompiler(
            dtcExecutable: hostEnvironment.dtcExecutable,
            executor: executor
        )
        self.kernelPatcher = GKIKernelBinaryPatcher(
            gzipExecutable: hostEnvironment.gzipExecutable,
            executor: executor
        )
        self.ramdiskBuilder = StealthRamdiskBuilder(
            hostEnvironment: hostEnvironment,
            executor: executor
        )
        self.offlineBaker = OfflinePartitionBaker(
            hostEnvironment: hostEnvironment,
            executor: executor
        )
        self.keyboxValidator = keyboxValidator
        self.digestCalculator = digestCalculator
        self.enableOfflineSystemBaking = enableOfflineSystemBaking
    }

    public func buildBootArtifacts(
        instance: VirtualMachineInstance,
        profile: DeviceProfile
    ) async throws -> KernelArtifactBundle {
        let kernelDir = instance.paths.kernelDirectory
        do {
            try FileManager.default.createDirectory(at: kernelDir, withIntermediateDirectories: true)
        } catch {
            throw MadDroidError.ioFailure(
                path: kernelDir.path,
                operation: "create_kernel_dir",
                reason: error.localizedDescription
            )
        }

        let payloadFiles = try payloadGenerator.generatePayload(instance: instance, profile: profile)

        let validatedKeyboxURL: URL?
        let keyboxSHA256: String?
        if let rawKeyboxPath = instance.config.keyboxXMLPath, !rawKeyboxPath.isEmpty {
            let url = URL(fileURLWithPath: rawKeyboxPath)
            let info = try keyboxValidator.validate(fileAt: url)
            validatedKeyboxURL = url
            keyboxSHA256 = info.sha256Digest
        } else {
            validatedKeyboxURL = nil
            keyboxSHA256 = nil
        }

        // 1. Synthesize and compile Device Tree (.dts -> .dtb)
        //    For customQemuHVF: dump live QEMU 11.1.3 GICv3 HVF DTB, strip fw-cfg & all 32 virtio_mmio slots,
        //    patch OEM model/compatible + /firmware/android, and recompile so the kernel boots natively with full SMP!
        let dtsURL = kernelDir.appendingPathComponent("device.dts")
        let dtbURL = kernelDir.appendingPathComponent("device.dtb")
        if instance.config.backend == .customQemuHVF {
            let rawDTBURL = kernelDir.appendingPathComponent("qemu_virt_raw.dtb")
            let rawDTSURL = kernelDir.appendingPathComponent("qemu_virt_raw.dts")
            defer {
                try? FileManager.default.removeItem(at: rawDTBURL)
                try? FileManager.default.removeItem(at: rawDTSURL)
            }
            _ = try await executor.run(
                executableURL: hostEnvironment.qemuSystemAarch64Executable,
                arguments: [
                    "-machine", "virt,highmem=on,gic-version=3,dumpdtb=\(rawDTBURL.path)",
                    "-accel", "hvf",
                    "-cpu", "host",
                    "-smp", String(instance.config.cpuCoreCount),
                    "-m", "\(instance.config.ramMegabytes)M",
                    "-display", "none"
                ],
                environment: [:],
                workingDirectory: nil
            )
            try await dtbCompiler.decompile(dtbURL: rawDTBURL, outputDTSURL: rawDTSURL)
            let rawDTS = try String(contentsOf: rawDTSURL, encoding: .utf8)
            let patchedDTS = dtsGenerator.patchQEMUVirtDTS(rawDTS, instance: instance, profile: profile)
            try Data((patchedDTS + "\n").utf8).write(to: dtsURL, options: .atomic)
            try await dtbCompiler.compile(dtsSourceURL: dtsURL, outputDTBURL: dtbURL)
        } else {
            let dtsSource = try dtsGenerator.generateDTS(instance: instance, profile: profile)
            try Data((dtsSource + "\n").utf8).write(to: dtsURL, options: .atomic)
            try await dtbCompiler.compile(dtsSourceURL: dtsURL, outputDTBURL: dtbURL)
        }

        // 2. Patch GKI ARM64 kernel image (in-place ABI-safe banner, proc banner, and init_uts_ns)
        let effectiveKernelRelease = KernelReleaseCompatibility.effectiveUTSRelease(
            profileRelease: profile.soc.kernelRelease,
            apiLevel: instance.config.apiLevel
        )
        let effectiveKernelVersion = KernelReleaseCompatibility.effectiveVersionString(
            profileRelease: profile.soc.kernelRelease,
            profileVersionString: profile.soc.kernelVersionString,
            apiLevel: instance.config.apiLevel
        )
        let systemImageDir = hostEnvironment.systemImageDirectory(for: instance.config.apiLevel)
        let customGKI61URL = hostEnvironment.guestNativeBinariesDirectory
            .appendingPathComponent("maddroid_gki61_arm64_Image.gz")
        let useCustomBuiltInKernel = instance.config.apiLevel == .android14API34
            && (instance.config.stealthLevel == .paranoidKernel || instance.config.stealthLevel == .deepHardware)
            && FileManager.default.fileExists(atPath: customGKI61URL.path)
        let sourceKernelURL = useCustomBuiltInKernel
            ? customGKI61URL
            : systemImageDir.appendingPathComponent("kernel-ranchu")
        let patchedKernelURL = kernelDir.appendingPathComponent("Image.gz")
        let hardwareProfileContext: GKIHardwareProfilePatchContext?
        if instance.config.stealthLevel == .paranoidKernel || instance.config.stealthLevel == .deepHardware {
            let stubURL = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent("kernel_profile_stub.bin")
            let maxVCPUs = instance.config.backend == .aospHeadlessHVF
                ? min(8, max(2, instance.config.cpuCoreCount))
                : min(12, max(2, instance.config.cpuCoreCount))
            hardwareProfileContext = GKIHardwareProfilePatchContext(
                stubBinaryURL: stubURL,
                profile: profile,
                identity: instance.identity,
                apiLevel: instance.config.apiLevel,
                maxVirtualCPUs: maxVCPUs
            )
        } else {
            hardwareProfileContext = nil
        }
        try await kernelPatcher.patchGKIImage(
            sourceKernelGzipURL: sourceKernelURL,
            targetKernelRelease: effectiveKernelRelease,
            targetKernelVersionString: effectiveKernelVersion,
            outputKernelGzipURL: patchedKernelURL,
            hardwareProfileContext: hardwareProfileContext
        )

        // 3. Compose early-init stealth ramdisk (multi-cpio LZ4 legacy)
        let baseRamdiskURL = systemImageDir.appendingPathComponent("ramdisk.img")
        let stealthRamdiskURL = kernelDir.appendingPathComponent("ramdisk-stealth.img")
        try await ramdiskBuilder.buildStealthRamdisk(
            baseRamdiskURL: baseRamdiskURL,
            payloadFiles: payloadFiles,
            profile: profile,
            stealthLevel: instance.config.stealthLevel,
            validatedKeyboxURL: validatedKeyboxURL,
            outputRamdiskURL: stealthRamdiskURL,
            stripVendorRamdiskKernelModules: useCustomBuiltInKernel,
            backend: instance.config.backend
        )

        // 3b. Offline-bake Android super logical partitions (eliminates all runtime overlayfs & build.prop bind-mounts)
        let bakedSysdirURL: URL?
        if enableOfflineSystemBaking {
            switch try await offlineBaker.bakeOfflineSystemDirectory(
                instance: instance,
                profile: profile,
                payloadFiles: payloadFiles
            ) {
            case let .baked(sysdirURL, _):
                bakedSysdirURL = sysdirURL
            case .skippedUnsupportedImage:
                bakedSysdirURL = nil
            }
        } else {
            bakedSysdirURL = nil
        }

        // 3c. For customQemuHVF, append Linux bootconfig trailer to ramdisk-stealth.img so Android 14
        //     first_stage_init reads boot_devices/hardware/vbmeta from /proc/bootconfig while /proc/cmdline stays OEM-clean.
        if instance.config.backend == .customQemuHVF {
            var bootconfigParams: [(String, String)] = [
                ("androidboot.boot_devices", "4010000000.pcie"),
                ("androidboot.hardware", profile.soc.hardwareName),
                ("androidboot.fstab_suffix", profile.soc.hardwareName),
                ("androidboot.serialno", instance.identity.serialNumber),
                ("androidboot.wificountrycode", instance.identity.countryISO.uppercased()),
                ("androidboot.verifiedbootstate", "green"),
                ("androidboot.vbmeta.device_state", "locked"),
                ("androidboot.flash.locked", "1"),
                ("androidboot.veritymode", "enforcing"),
                ("androidboot.selinux", "enforcing")
            ]
            if let sysdir = bakedSysdirURL {
                let vbURL = sysdir.appendingPathComponent("VerifiedBootParams.textproto")
                if let vbText = try? String(contentsOf: vbURL, encoding: .utf8) {
                    for rawLine in vbText.split(separator: "\n") {
                        let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
                        if trimmed.hasPrefix("param: \""), trimmed.hasSuffix("\"") {
                            let inner = String(trimmed.dropFirst("param: \"".count).dropLast())
                            if let eq = inner.firstIndex(of: "=") {
                                let k = String(inner[..<eq])
                                let v = String(inner[inner.index(after: eq)...])
                                if k.hasPrefix("androidboot.vbmeta.") {
                                    bootconfigParams.append((k, v))
                                }
                            }
                        }
                    }
                }
            }
            try ramdiskBuilder.appendBootconfigTrailer(to: stealthRamdiskURL, parameters: bootconfigParams)
        }

        // 4. Write cryptographically verified manifest
        let manifest = KernelArtifactManifest(
            profileID: profile.id,
            apiLevel: instance.config.apiLevel,
            stealthLevel: instance.config.stealthLevel,
            kernelRelease: effectiveKernelRelease,
            kernelImageSHA256: try digestCalculator.sha256Hex(ofFileAt: patchedKernelURL),
            stealthRamdiskSHA256: try digestCalculator.sha256Hex(ofFileAt: stealthRamdiskURL),
            deviceTreeBlobSHA256: try digestCalculator.sha256Hex(ofFileAt: dtbURL),
            keyboxSHA256: keyboxSHA256,
            generatedAt: Date()
        )
        let manifestURL = kernelDir.appendingPathComponent("manifest.json")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let manifestData = try encoder.encode(manifest)
        try manifestData.write(to: manifestURL, options: .atomic)

        return KernelArtifactBundle(
            patchedKernelImageURL: patchedKernelURL,
            stealthRamdiskURL: stealthRamdiskURL,
            deviceTreeSourceURL: dtsURL,
            deviceTreeBlobURL: dtbURL,
            manifestURL: manifestURL,
            manifest: manifest,
            bakedSystemDirectoryURL: bakedSysdirURL
        )
    }
}
