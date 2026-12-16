import Foundation
import MadDroidDomain
import MadDroidStealth

public struct StealthRamdiskBuilder: Sendable {
    private static let lz4LegacyMagic: [UInt8] = [0x02, 0x21, 0x4C, 0x18]

    private let hostEnvironment: HostEnvironment
    private let executor: ProcessExecuting
    private let initScriptGenerator: EarlyInitScriptGenerator
    private let cpioMerger: CPIOArchiveMerger

    public init(
        hostEnvironment: HostEnvironment,
        executor: ProcessExecuting,
        initScriptGenerator: EarlyInitScriptGenerator = EarlyInitScriptGenerator(),
        cpioMerger: CPIOArchiveMerger = CPIOArchiveMerger()
    ) {
        self.hostEnvironment = hostEnvironment
        self.executor = executor
        self.initScriptGenerator = initScriptGenerator
        self.cpioMerger = cpioMerger
    }

    public func buildStealthRamdisk(
        baseRamdiskURL: URL,
        payloadFiles: StealthPayloadFiles,
        profile: DeviceProfile,
        stealthLevel: StealthLevel,
        validatedKeyboxURL: URL?,
        outputRamdiskURL: URL,
        stripVendorRamdiskKernelModules: Bool = false,
        backend: HypervisorBackendKind = .aospHeadlessHVF
    ) async throws {
        guard FileManager.default.fileExists(atPath: baseRamdiskURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: baseRamdiskURL.lastPathComponent,
                expectedPath: baseRamdiskURL.path
            )
        }

        let baseCompressed: Data
        do {
            baseCompressed = try Data(contentsOf: baseRamdiskURL)
        } catch {
            throw MadDroidError.ioFailure(
                path: baseRamdiskURL.path,
                operation: "read_base_ramdisk",
                reason: error.localizedDescription
            )
        }
        try verifyLZ4LegacyHeader(baseCompressed, path: baseRamdiskURL.path)

        let frames = try cpioMerger.splitLZ4LegacyFrames(baseCompressed, sourcePath: baseRamdiskURL.path)
        let stagingRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("maddroid_ramdisk_stage_\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: stagingRoot) }
        try FileManager.default.createDirectory(at: stagingRoot, withIntermediateDirectories: true)

        let frame0LZ4URL = stagingRoot.appendingPathComponent("frame0.lz4")
        try frames[0].write(to: frame0LZ4URL, options: .atomic)
        let frame0CPIO = try await executor.runRawData(
            executableURL: hostEnvironment.lz4Executable,
            arguments: ["-dc", frame0LZ4URL.path],
            environment: [:]
        )

        var entries = try cpioMerger.parseEntries(archiveData: frame0CPIO, sourcePath: baseRamdiskURL.path)

        // Never ship Magisk Manager stub APK (prevents com.topjohnwu.magisk from ever being installed)
        entries.removeAll { $0.path == "overlay.d/sbin/stub.xz" }

        // If base ramdisk is stock AOSP (e.g. Android 14 API 34) without early-init bootstrapper,
        // automatically inject Magisk v27 early-init bootstrapper (WITHOUT stub.xz) while backing up stock init.
        let hasEarlyInitBootstrap = entries.contains { $0.path == ".backup/.magisk" }
        if !hasEarlyInitBootstrap {
            try await injectEarlyInitBootstrapper(into: &entries, stagingRoot: stagingRoot)
        } else {
            // Strip stub.xz from .backup/.rmlist if present
            if let rmlistIdx = entries.firstIndex(where: { $0.path == ".backup/.rmlist" }) {
                let cleanedRmList = Data("overlay.d\0overlay.d/sbin\0overlay.d/sbin/magisk64.xz\0".utf8)
                entries[rmlistIdx].payload = cleanedRmList
            }
        }

        // Remove any prior MadDroid entries so rebuilds are strictly idempotent
        let managedPrefixes = ["overlay.d/init.maddroid.rc", "overlay.d/sbin/maddroid", "overlay.d/sbin/lib", "overlay.d/sbin/VkLayer", "overlay.d/sbin/MadDroid", "overlay.d/sbin/magiskpolicy"]
        entries.removeAll { entry in
            managedPrefixes.contains { entry.path.hasPrefix($0) }
        }

        var existingPaths = Set(entries.map(\.path))
        if !existingPaths.contains("overlay.d") {
            entries.append(CPIOEntry.directory(path: "overlay.d", permissions: 0o750))
            existingPaths.insert("overlay.d")
        }
        if !existingPaths.contains("overlay.d/sbin") {
            entries.append(CPIOEntry.directory(path: "overlay.d/sbin", permissions: 0o750))
            existingPaths.insert("overlay.d/sbin")
        }

        let initRC = initScriptGenerator.generateInitRC(
            profile: profile,
            stealthLevel: stealthLevel,
            backend: backend
        )
        entries.append(
            CPIOEntry.regularFile(
                path: "overlay.d/init.maddroid.rc",
                permissions: 0o644,
                data: Data((initRC + "\n").utf8)
            )
        )

        let nativeBinaries: [(name: String, mode: UInt32)] = [
            ("maddroid-stealthd", 0o755),
            ("maddroid-audit", 0o755),
            ("maddroid-wifi-radios", 0o755),
            ("maddroid-bt-vhci", 0o755),
            ("libmaddroid_ril_proxy.so", 0o644),
            ("libmaddroid_sensors_proxy.so", 0o644),
            ("libGLESv2_maddroid_proxy.so", 0o644),
            ("libEGL_maddroid_proxy.so", 0o644),
            ("libvulkan_maddroid_hal.so", 0o644),
            ("libVkLayer_maddroid_spoof.so", 0o644),
            ("libEGL_maddroid_shim.so", 0o644),
            ("VkLayer_maddroid_spoof.json", 0o644),
            ("MadDroidRealPhoneOverlay.apk", 0o644)
        ]
        for binary in nativeBinaries {
            let source = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent(binary.name)
            guard FileManager.default.fileExists(atPath: source.path) else {
                throw MadDroidError.missingRequiredBinary(binaryName: binary.name, searchedPath: source.path)
            }
            let data = try Data(contentsOf: source)
            entries.append(
                CPIOEntry.regularFile(
                    path: "overlay.d/sbin/\(binary.name)",
                    permissions: binary.mode,
                    data: data
                )
            )
        }

        // Stage standalone magiskpolicy so stealthd can apply live SELinux gpu_device policy in phase=fs
        let magiskPolicySource = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent("magiskpolicy")
        if FileManager.default.fileExists(atPath: magiskPolicySource.path) {
            let policyData = try Data(contentsOf: magiskPolicySource)
            entries.append(
                CPIOEntry.regularFile(
                    path: "overlay.d/sbin/magiskpolicy",
                    permissions: 0o755,
                    data: policyData
                )
            )
        }

        let flatPayloadMappings: [(source: URL, stagedName: String)] = [
            (payloadFiles.propsFile, "maddroid_props.env"),
            (payloadFiles.cpuInfoFile, "maddroid_cpuinfo.fake"),
            (payloadFiles.versionFile, "maddroid_version.fake"),
            (payloadFiles.cmdlineFile, "maddroid_cmdline.fake"),
            (payloadFiles.gpuSpoofFile, "maddroid_gpu_spoof.json"),
            (payloadFiles.telephonySpoofFile, "maddroid_telephony_spoof.json"),
            (payloadFiles.networkSpoofFile, "maddroid_network_spoof.json"),
            (payloadFiles.sensorSpoofFile, "maddroid_sensor_spoof.tsv"),
            (payloadFiles.featuresXMLFile, "maddroid_device_features.xml"),
            (payloadFiles.auditExpectationFile, "maddroid_audit_expected.json")
        ]
        for mapping in flatPayloadMappings {
            let data = try Data(contentsOf: mapping.source)
            entries.append(
                CPIOEntry.regularFile(
                    path: "overlay.d/sbin/\(mapping.stagedName)",
                    permissions: 0o644,
                    data: data
                )
            )
        }

        if let validatedKeyboxURL {
            let data = try Data(contentsOf: validatedKeyboxURL)
            entries.append(
                CPIOEntry.regularFile(
                    path: "overlay.d/sbin/maddroid_keybox.xml",
                    permissions: 0o600,
                    data: data
                )
            )
        }

        if backend == .customQemuHVF {
            let hostAdbPubKey = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".android/adbkey.pub")
            if FileManager.default.fileExists(atPath: hostAdbPubKey.path),
               let pubKeyData = try? Data(contentsOf: hostAdbPubKey),
               !pubKeyData.isEmpty {
                entries.append(
                    CPIOEntry.regularFile(
                        path: "overlay.d/sbin/maddroid_adbkey.pub",
                        permissions: 0o644,
                        data: pubKeyData
                    )
                )
            }
        }

        // Normalize all injected & root entries to UID=0 GID=0 so zero host macOS UIDs ever appear in guest.
        let rebuiltFrame0CPIO = cpioMerger.serializeEntries(entries)
        let mergedCPIOURL = stagingRoot.appendingPathComponent("merged_frame0.cpio")
        let compressedFrame0URL = stagingRoot.appendingPathComponent("merged_frame0.cpio.lz4")
        try rebuiltFrame0CPIO.write(to: mergedCPIOURL, options: .atomic)

        _ = try await executor.run(
            executableURL: hostEnvironment.lz4Executable,
            arguments: ["-l", "-9", "-f", mergedCPIOURL.path, compressedFrame0URL.path],
            environment: [:],
            workingDirectory: nil
        )

        var finalRamdisk = try Data(contentsOf: compressedFrame0URL)
        try verifyLZ4LegacyHeader(finalRamdisk, path: compressedFrame0URL.path)

        // Preserve trailing vendor_ramdisk LZ4 frames; when booting Stage 5 custom built-in kernel,
        // strip emulator *.ko modules & empty modules.load so /proc/modules stays 100% clean.
        // For customQemuHVF (PCI UFS), also replace first_stage_ramdisk/fstab.ranchu with OEM UFS fstab.<hw>.
        if frames.count > 1 {
            let needsFrameRewrite = stripVendorRamdiskKernelModules || backend == .customQemuHVF
            for frameIndex in 1..<frames.count {
                if !needsFrameRewrite {
                    finalRamdisk.append(frames[frameIndex])
                    continue
                }
                let rawFrameURL = stagingRoot.appendingPathComponent("frame\(frameIndex).lz4")
                try frames[frameIndex].write(to: rawFrameURL, options: .atomic)
                let frameCPIO = try await executor.runRawData(
                    executableURL: hostEnvironment.lz4Executable,
                    arguments: ["-dc", rawFrameURL.path],
                    environment: [:]
                )
                var frameEntries = try cpioMerger.parseEntries(archiveData: frameCPIO, sourcePath: rawFrameURL.path)
                if stripVendorRamdiskKernelModules {
                    frameEntries.removeAll { entry in
                        entry.path.hasSuffix(".ko")
                    }
                    for idx in frameEntries.indices {
                        if frameEntries[idx].path.hasSuffix("/modules.load") || frameEntries[idx].path == "lib/modules/modules.load" {
                            frameEntries[idx].payload = Data()
                        }
                    }
                }
                if backend == .customQemuHVF {
                    let hasFirstStageFstab = frameEntries.contains { $0.path.hasPrefix("first_stage_ramdisk/fstab.") }
                    if hasFirstStageFstab {
                        frameEntries.removeAll { $0.path.hasPrefix("first_stage_ramdisk/fstab.") }
                        let ufsFstab = Self.buildCustomQemuUFSFstab()
                        frameEntries.append(
                            CPIOEntry.regularFile(
                                path: "first_stage_ramdisk/fstab.\(profile.soc.hardwareName)",
                                permissions: 0o644,
                                data: Data(ufsFstab.utf8)
                            )
                        )
                    }
                }
                let rebuiltFrameCPIO = cpioMerger.serializeEntries(frameEntries)
                let cleanedCPIOURL = stagingRoot.appendingPathComponent("cleaned_frame\(frameIndex).cpio")
                let cleanedLZ4URL = stagingRoot.appendingPathComponent("cleaned_frame\(frameIndex).cpio.lz4")
                try rebuiltFrameCPIO.write(to: cleanedCPIOURL, options: .atomic)
                _ = try await executor.run(
                    executableURL: hostEnvironment.lz4Executable,
                    arguments: ["-l", "-9", "-f", cleanedCPIOURL.path, cleanedLZ4URL.path],
                    environment: [:],
                    workingDirectory: nil
                )
                finalRamdisk.append(try Data(contentsOf: cleanedLZ4URL))
            }
        }

        do {
            try finalRamdisk.write(to: outputRamdiskURL, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(
                path: outputRamdiskURL.path,
                operation: "write_stealth_ramdisk",
                reason: error.localizedDescription
            )
        }
    }

    private func injectEarlyInitBootstrapper(
        into entries: inout [CPIOEntry],
        stagingRoot: URL
    ) async throws {
        guard let initIndex = entries.firstIndex(where: { $0.path == "init" }) else {
            throw MadDroidError.invalidConfiguration(
                field: "ramdisk.init",
                reason: "Base ramdisk frame 0 does not contain /init binary"
            )
        }

        let magiskInitURL = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent("magiskinit")
        let magisk64XZURL = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent("magisk64.xz")
        for req in [("magiskinit", magiskInitURL), ("magisk64.xz", magisk64XZURL)] {
            guard FileManager.default.fileExists(atPath: req.1.path) else {
                throw MadDroidError.missingRequiredBinary(binaryName: req.0, searchedPath: req.1.path)
            }
        }

        let origInitURL = stagingRoot.appendingPathComponent("stock_init")
        try entries[initIndex].payload.write(to: origInitURL, options: .atomic)
        let compressedInitXZ = try await executor.runRawData(
            executableURL: hostEnvironment.xzExecutable,
            arguments: ["--format=xz", "--check=crc32", "-z", "-c", origInitURL.path],
            environment: [:]
        )

        let magiskInitData = try Data(contentsOf: magiskInitURL)
        let magisk64XZData = try Data(contentsOf: magisk64XZURL)

        entries[initIndex] = CPIOEntry.regularFile(path: "init", permissions: 0o750, data: magiskInitData)

        let magiskConfig = Data("KEEPVERITY=true\nKEEPFORCEENCRYPT=true\nRECOVERYMODE=false\n".utf8)
        let rmList = Data("overlay.d\0overlay.d/sbin\0overlay.d/sbin/magisk64.xz\0".utf8)

        entries.append(CPIOEntry.directory(path: ".backup", permissions: 0o000))
        entries.append(CPIOEntry.regularFile(path: ".backup/.magisk", permissions: 0o000, data: magiskConfig))
        entries.append(CPIOEntry.regularFile(path: ".backup/.rmlist", permissions: 0o000, data: rmList))
        entries.append(CPIOEntry.regularFile(path: ".backup/init.xz", permissions: 0o750, data: compressedInitXZ))

        if !entries.contains(where: { $0.path == "overlay.d" }) {
            entries.append(CPIOEntry.directory(path: "overlay.d", permissions: 0o750))
        }
        if !entries.contains(where: { $0.path == "overlay.d/sbin" }) {
            entries.append(CPIOEntry.directory(path: "overlay.d/sbin", permissions: 0o750))
        }
        entries.append(CPIOEntry.regularFile(path: "overlay.d/sbin/magisk64.xz", permissions: 0o644, data: magisk64XZData))
    }

    public static func buildCustomQemuUFSFstab() -> String {
        """
        # Android UFS fstab
        #<src>                                                <mnt_point>   <type>  <mnt_flags and options>                                  <fs_mgr_flags>
        system                                                /system       ext4    ro,barrier=1                                             wait,logical,first_stage_mount
        vendor                                                /vendor       ext4    ro,barrier=1                                             wait,logical,first_stage_mount
        product                                               /product      ext4    ro,barrier=1                                             wait,logical,first_stage_mount
        system_dlkm                                           /system_dlkm  erofs   ro                                                       wait,logical,first_stage_mount
        system_ext                                            /system_ext   ext4    ro,barrier=1                                             wait,logical,first_stage_mount
        /dev/block/by-name/metadata                           /metadata     ext4    noatime,nosuid,nodev                                     wait,formattable,first_stage_mount
        /dev/block/by-name/userdata                           /data         ext4    noatime,nosuid,nodev,nomblk_io_submit,errors=panic       wait,check,formattable,quota,reservedsize=128M,latemount
        /dev/block/zram0                                      none          swap    defaults                                                 zramsize=4294967296
        """ + "\n"
    }

    /// Appends a standard Linux kernel `bootconfig` trailer (`padded_text + u32_le(size) + u32_le(csum) + "#BOOTCONFIG\n"`)
    /// to an existing ramdisk image. Required for standalone QEMU HVF (`CONFIG_BOOT_CONFIG=y`) so Android 14
    /// `first_stage_init` reads `androidboot.*` from `/proc/bootconfig` while `/proc/cmdline` remains 100% OEM-clean.
    public func appendBootconfigTrailer(
        to ramdiskURL: URL,
        parameters: [(String, String)]
    ) throws {
        var text = ""
        for (key, value) in parameters {
            let escaped = value.replacingOccurrences(of: "\"", with: "\\\"")
            text += "\(key) = \"\(escaped)\"\n"
        }
        var payload = Data(text.utf8)
        // Linux lib/bootconfig.c requires 4-byte alignment of bootconfig payload size
        let rem = payload.count % 4
        if rem != 0 {
            payload.append(Data(repeating: 0, count: 4 - rem))
        }
        var csum: UInt32 = 0
        for byte in payload {
            csum = csum &+ UInt32(byte)
        }
        var sizeLE = UInt32(payload.count).littleEndian
        var csumLE = csum.littleEndian
        var trailer = payload
        trailer.append(Data(bytes: &sizeLE, count: 4))
        trailer.append(Data(bytes: &csumLE, count: 4))
        trailer.append(Data("#BOOTCONFIG\n".utf8))

        var existing = try Data(contentsOf: ramdiskURL)
        existing.append(trailer)
        try existing.write(to: ramdiskURL, options: .atomic)
    }

    private func verifyLZ4LegacyHeader(_ data: Data, path: String) throws {
        guard data.count >= 4, Array(data.prefix(4)) == Self.lz4LegacyMagic else {
            throw MadDroidError.invalidConfiguration(
                field: "ramdisk.lz4Header",
                reason: "Ramdisk '\(path)' does not start with LZ4 legacy magic 02 21 4C 18"
            )
        }
    }
}
