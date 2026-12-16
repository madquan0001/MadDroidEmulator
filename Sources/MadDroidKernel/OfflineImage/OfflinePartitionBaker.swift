import CryptoKit
import Foundation
import MadDroidDomain
import MadDroidStealth

public enum OfflineSuperBakeOutcome: Sendable, Equatable {
    case baked(sysdirURL: URL, cacheHit: Bool)
    case skippedUnsupportedImage(reason: String)
}

/// Offline Android `super` partition baker: permanently bakes all profile-driven properties,
/// vendor GPU/Vulkan/Sensors/RIL/BT/Wi-Fi binaries, HAL hardening, pipe cloaking, RROs, and
/// synthesized unique OEM Vorbis audio directly into read-only ext4/EROFS partitions inside a
/// per-VM `sysdir/system.img`. Eliminates all runtime `overlayfs` (`/mnt/.ovl`) and `build.prop`
/// bind-mounts from `/proc/self/mountinfo`.
public struct OfflinePartitionBaker: Sendable {
    private static let bakerFormatVersion = "maddroid_offline_baker_v40"
    private static let ctxSystemFile = "u:object_r:system_file:s0"
    private static let ctxVendorFile = "u:object_r:vendor_file:s0"
    private static let ctxVendorConfigs = "u:object_r:vendor_configs_file:s0"
    private static let ctxSameProcessHal = "u:object_r:same_process_hal_file:s0"
    private static let ctxVendorOverlay = "u:object_r:vendor_overlay_file:s0"

    private let hostEnvironment: HostEnvironment
    private let executor: ProcessExecuting
    private let superEditor: AndroidSuperImageEditor
    private let elfScrubber = ELF64DynamicSymbolScrubber()

    public init(
        hostEnvironment: HostEnvironment,
        executor: ProcessExecuting,
        superEditor: AndroidSuperImageEditor = AndroidSuperImageEditor()
    ) {
        self.hostEnvironment = hostEnvironment
        self.executor = executor
        self.superEditor = superEditor
    }

    public func bakeOfflineSystemDirectory(
        instance: VirtualMachineInstance,
        profile: DeviceProfile,
        payloadFiles: StealthPayloadFiles
    ) async throws -> OfflineSuperBakeOutcome {
        guard instance.config.stealthLevel == .paranoidKernel else {
            return .skippedUnsupportedImage(reason: "Offline baking enabled only for paranoid_kernel stealth level")
        }
        guard let debugfsURL = hostEnvironment.debugfsExecutable,
              let e2fsckURL = hostEnvironment.e2fsckExecutable,
              let resize2fsURL = hostEnvironment.resize2fsExecutable else {
            return .skippedUnsupportedImage(reason: "Homebrew e2fsprogs (debugfs/e2fsck/resize2fs) not installed")
        }

        let sdkSysdir = hostEnvironment.systemImageDirectory(for: instance.config.apiLevel)
        let stockSystemImg = sdkSysdir.appendingPathComponent("system.img")
        guard superEditor.isAndroidSuperGPTImage(at: stockSystemImg) else {
            return .skippedUnsupportedImage(reason: "System image '\(stockSystemImg.path)' is not GPT Android super")
        }

        let kernelDir = instance.paths.kernelDirectory
        let sysdirURL = kernelDir.appendingPathComponent("sysdir", isDirectory: true)
        let bakedSystemImgURL = sysdirURL.appendingPathComponent("system.img")
        let vbParamsURL = sysdirURL.appendingPathComponent("VerifiedBootParams.textproto")
        let stampURL = kernelDir.appendingPathComponent("baked_system.stamp")

        let expectedStamp = try computeInputStamp(
            stockSystemImg: stockSystemImg,
            payloadFiles: payloadFiles,
            profile: profile,
            identity: instance.identity,
            backend: instance.config.backend
        )
        let fm = FileManager.default
        if fm.fileExists(atPath: bakedSystemImgURL.path),
           fm.fileExists(atPath: vbParamsURL.path),
           let existingStamp = try? String(contentsOf: stampURL, encoding: .utf8),
           existingStamp.trimmingCharacters(in: .whitespacesAndNewlines) == expectedStamp {
            try linkCompanionSysdirFiles(sdkSysdir: sdkSysdir, kernelDir: kernelDir, sysdirURL: sysdirURL)
            return .baked(sysdirURL: sysdirURL, cacheHit: true)
        }

        try fm.createDirectory(at: sysdirURL, withIntermediateDirectories: true)
        // Free previous baked system.img before extracting fresh partitions so tight SSDs never hit ENOSPC.
        if fm.fileExists(atPath: bakedSystemImgURL.path) {
            try? fm.removeItem(at: bakedSystemImgURL)
        }
        let workDir = fm.temporaryDirectory.appendingPathComponent(
            "maddroid_bake_\(instance.config.id.uuidString.prefix(8))_\(UUID().uuidString.prefix(6))",
            isDirectory: true
        )
        try fm.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: workDir) }

        let targetProps = try parsePropsEnvFile(at: payloadFiles.propsFile)
        let sensorBundle = try parseSensorSpoofTSV(at: payloadFiles.sensorSpoofFile)
        let mutator = Ext4OfflineMutator(
            debugfsExecutable: debugfsURL,
            e2fsckExecutable: e2fsckURL,
            resize2fsExecutable: resize2fsURL,
            executor: executor
        )

        // 1. Extract all 5 logical partitions from stock super image
        let layout = try superEditor.extractSuperPartitions(from: stockSystemImg, into: workDir)
        var partByName: [String: ExtractedSuperPartition] = [:]
        for p in layout.partitions {
            partByName[p.name] = p
        }

        // 2. Bake `system` ext4 (sync /system/build.prop + OEM releasekey otacerts.zip + clean NOTICE.xml.gz)
        var oemSigningMaterial: OEMReleaseSigningMaterial?
        if let systemPart = partByName["system"] {
            oemSigningMaterial = try await bakeSystemPartition(
                imageURL: systemPart.fileURL,
                workDir: workDir,
                profile: profile,
                backend: instance.config.backend,
                targetProps: targetProps,
                mutator: mutator
            )
        }

        // 3. Bake `system_dlkm` EROFS in-place (sync /etc/build.prop)
        if let dlkmPart = partByName["system_dlkm"], dlkmPart.isEROFS {
            try superEditor.patchSystemDlkmErofsBuildProp(erofsURL: dlkmPart.fileURL) { rawText in
                synchronizeBuildPropText(rawText, targetProps: targetProps)
            }
        }

        // 4. Bake `system_ext` ext4 (sync /etc/build.prop + remove emulator priv-apps + clean NOTICE.xml.gz)
        if let sysExtPart = partByName["system_ext"] {
            try await bakeSystemExtPartition(
                imageURL: sysExtPart.fileURL,
                workDir: workDir,
                targetProps: targetProps,
                mutator: mutator
            )
        }

        // 5. Bake `product` ext4 (sync build.prop, clean permissions/RROs/Pixel stubs/NOTICE, OEM-signed RRO, unique OEM audio)
        if let productPart = partByName["product"] {
            try await bakeProductPartition(
                imageURL: productPart.fileURL,
                workDir: workDir,
                profile: profile,
                targetProps: targetProps,
                oemSigningMaterial: oemSigningMaterial,
                mutator: mutator
            )
        }

        // 6. Bake `vendor` ext4 (sync 3 build.props, GPU/Vulkan/Sensors/RIL/BT/Wi-Fi proxies, HAL hardening, pipe cloaking)
        if let vendorPart = partByName["vendor"] {
            try await bakeVendorPartition(
                imageURL: vendorPart.fileURL,
                workDir: workDir,
                apiLevel: instance.config.apiLevel,
                backend: instance.config.backend,
                profile: profile,
                identity: instance.identity,
                payloadFiles: payloadFiles,
                targetProps: targetProps,
                sensorBundle: sensorBundle,
                mutator: mutator
            )
        }

        // 7. Repack all 5 partitions into a clean bootable GPT + vbmeta + super image
        //    (4096B native sectors for customQemuHVF PCI UFS ufs-lu; 512B sectors for aospHeadlessHVF)
        let baked = try superEditor.repackSuperImage(
            layout: layout,
            outputSystemImageURL: bakedSystemImgURL,
            gptSectorSize: instance.config.backend == .customQemuHVF ? 4096 : 512
        )
        let vbParamsText = superEditor.buildVerifiedBootParamsTextproto(
            vbmetaSize: baked.vbmetaSize,
            vbmetaSHA256Hex: baked.vbmetaSHA256Hex
        )
        try Data((vbParamsText + "\n").utf8).write(to: vbParamsURL, options: .atomic)
        try linkCompanionSysdirFiles(sdkSysdir: sdkSysdir, kernelDir: kernelDir, sysdirURL: sysdirURL)
        try Data((expectedStamp + "\n").utf8).write(to: stampURL, options: .atomic)

        return .baked(sysdirURL: sysdirURL, cacheHit: false)
    }

    // MARK: - Partition Bakers

    private struct OEMReleaseSigningMaterial {
        let pk8KeyURL: URL
        let certPEMURL: URL
    }

    private func bakeSystemPartition(
        imageURL: URL,
        workDir: URL,
        profile: DeviceProfile,
        backend: HypervisorBackendKind,
        targetProps: [String: String],
        mutator: Ext4OfflineMutator
    ) async throws -> OEMReleaseSigningMaterial? {
        try await mutator.prepareWritable(imageURL: imageURL, extraMegabytes: 48)
        var ops: [Ext4BatchOperation] = []
        let dumped = workDir.appendingPathComponent("sys_build.prop")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/system/build.prop", toHostURL: dumped) {
            let orig = try String(contentsOf: dumped, encoding: .utf8)
            let synced = synchronizeBuildPropText(orig, targetProps: targetProps)
            try Data(synced.utf8).write(to: dumped, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: dumped,
                    ext4Path: "/system/build.prop",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxSystemFile
                )
            )
        }

        // Replace emulator/releasekey.x509.pem inside /system/etc/security/otacerts.zip with an authentic OEM releasekey.x509.pem
        var signingMaterial: OEMReleaseSigningMaterial?
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/system/etc/security/otacerts.zip") {
            let otaZipURL = workDir.appendingPathComponent("otacerts.zip")
            if let material = try await buildCleanOEMOtaCertsZip(for: profile, outputURL: otaZipURL, workDir: workDir) {
                signingMaterial = material
                ops.append(
                    .writeFile(
                        hostURL: otaZipURL,
                        ext4Path: "/system/etc/security/otacerts.zip",
                        uid: 0,
                        gid: 0,
                        modeOctal: "0644",
                        selinuxContext: Self.ctxSystemFile
                    )
                )
            }
        }

        try await cleanNoticeXmlGz(
            imageURL: imageURL,
            ext4Path: "/system/etc/NOTICE.xml.gz",
            stageURL: workDir.appendingPathComponent("sys_NOTICE.xml.gz"),
            selinuxContext: Self.ctxSystemFile,
            mutator: mutator,
            ops: &ops
        )

        // Align Framework Compatibility Matrix kernel config checks with our custom GCC-built
        // UFS GKI 5.15 kernel (which omits Clang-only build flags and builds PPP/L2TP/PPTP as =m)
        // so libvintf VintfObject.verifyWithoutAvb() returns 0 (COMPATIBLE) with zero boot warnings.
        if backend == .customQemuHVF {
            let gccKernelExcludedConfigs: Set<String> = [
                "CONFIG_ANDROID",
                "CONFIG_AS_IS_LLVM",
                "CONFIG_CC_IS_CLANG",
                "CONFIG_LD_IS_LLD",
                "CONFIG_SHADOW_CALL_STACK",
                "CONFIG_L2TP",
                "CONFIG_PPP",
                "CONFIG_PPPOL2TP",
                "CONFIG_PPP_BSDCOMP",
                "CONFIG_PPP_DEFLATE",
                "CONFIG_PPP_MPPE",
                "CONFIG_PPTP"
            ]
            for matrixFile in ["compatibility_matrix.7.xml", "compatibility_matrix.8.xml"] {
                let ext4MatrixPath = "/system/etc/vintf/\(matrixFile)"
                let stagedMatrix = workDir.appendingPathComponent("sys_\(matrixFile)")
                if try await mutator.dumpFile(imageURL: imageURL, ext4Path: ext4MatrixPath, toHostURL: stagedMatrix) {
                    let raw = try String(contentsOf: stagedMatrix, encoding: .utf8)
                    let aligned = Self.stripVintfKernelConfigEntries(raw, keys: gccKernelExcludedConfigs)
                    if aligned != raw {
                        try Data(aligned.utf8).write(to: stagedMatrix, options: .atomic)
                        ops.append(
                            .writeFile(
                                hostURL: stagedMatrix,
                                ext4Path: ext4MatrixPath,
                                uid: 0,
                                gid: 0,
                                modeOctal: "0644",
                                selinuxContext: Self.ctxSystemFile
                            )
                        )
                    }
                }
            }
        }

        try await mutator.applyBatch(imageURL: imageURL, operations: ops)
        try await mutator.finalizeAndVerify(imageURL: imageURL)
        return signingMaterial
    }

    private static func stripVintfKernelConfigEntries(_ xml: String, keys: Set<String>) -> String {
        let lines = xml.components(separatedBy: "\n")
        var result: [String] = []
        result.reserveCapacity(lines.count)
        var inConditions = false
        var idx = 0
        while idx < lines.count {
            let trimmed = lines[idx].trimmingCharacters(in: .whitespaces)
            if trimmed == "<conditions>" {
                inConditions = true
                result.append(lines[idx])
                idx += 1
                continue
            }
            if trimmed == "</conditions>" {
                inConditions = false
                result.append(lines[idx])
                idx += 1
                continue
            }
            if !inConditions && trimmed == "<config>" {
                var block: [String] = [lines[idx]]
                var cursor = idx + 1
                var dropBlock = false
                while cursor < lines.count {
                    let curLine = lines[cursor]
                    block.append(curLine)
                    let curTrimmed = curLine.trimmingCharacters(in: .whitespaces)
                    if curTrimmed.hasPrefix("<key>") && curTrimmed.hasSuffix("</key>") {
                        let start = curTrimmed.index(curTrimmed.startIndex, offsetBy: 5)
                        let end = curTrimmed.index(curTrimmed.endIndex, offsetBy: -6)
                        let keyName = String(curTrimmed[start..<end])
                        if keys.contains(keyName) {
                            dropBlock = true
                        }
                    }
                    cursor += 1
                    if curTrimmed == "</config>" {
                        break
                    }
                }
                if !dropBlock {
                    result.append(contentsOf: block)
                }
                idx = cursor
                continue
            }
            result.append(lines[idx])
            idx += 1
        }
        return result.joined(separator: "\n")
    }

    private func bakeSystemExtPartition(
        imageURL: URL,
        workDir: URL,
        targetProps: [String: String],
        mutator: Ext4OfflineMutator
    ) async throws {
        try await mutator.prepareWritable(imageURL: imageURL, extraMegabytes: 32)
        var ops: [Ext4BatchOperation] = []

        let dumped = workDir.appendingPathComponent("sysext_build.prop")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/build.prop", toHostURL: dumped) {
            let orig = try String(contentsOf: dumped, encoding: .utf8)
            let synced = synchronizeBuildPropText(orig, targetProps: targetProps)
            try Data(synced.utf8).write(to: dumped, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: dumped,
                    ext4Path: "/etc/build.prop",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxSystemFile
                )
            )
        }

        let emulatorPrivApps = [
            "MultiDisplayProvider",
            "EmulatorRadioConfig",
            "GoogleSdkSetup",
            "CFSatelliteService"
        ]
        for appName in emulatorPrivApps {
            let dirPath = "/priv-app/\(appName)"
            if try await mutator.fileExists(imageURL: imageURL, ext4Path: dirPath) {
                let delOps = try await mutator.collectRecursiveDeleteOperations(imageURL: imageURL, directoryPath: dirPath)
                ops.append(contentsOf: delOps)
            }
        }
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/lib64/libemulator_multidisplay_jni.so") {
            ops.append(.removeFile(path: "/lib64/libemulator_multidisplay_jni.so"))
        }
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/permissions/com.android.emulator.radio.config.xml") {
            ops.append(.removeFile(path: "/etc/permissions/com.android.emulator.radio.config.xml"))
        }
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/permissions/com.google.android.googlesdksetup.xml") {
            ops.append(.removeFile(path: "/etc/permissions/com.google.android.googlesdksetup.xml"))
        }
        // Neutralize /system_ext/bin/init.qemu-adb-keys.sh -> /system_ext/bin/init.oem-adb-keys.sh
        let sysExtBinEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/bin")
        if let adbKeyEntry = sysExtBinEntries.first(where: { $0.name == "init.qemu-adb-keys.sh" && $0.isRegularFile }) {
            let stagedAdbScript = workDir.appendingPathComponent("init.oem-adb-keys.sh")
            if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/bin/init.qemu-adb-keys.sh", toHostURL: stagedAdbScript) {
                let scriptCtx: String
                if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/bin/init.qemu-adb-keys.sh") {
                    scriptCtx = Self.neutralizeSELinuxContext(existing)
                } else {
                    scriptCtx = Self.ctxSystemFile
                }
                ops.append(
                    .writeFile(
                        hostURL: stagedAdbScript,
                        ext4Path: "/bin/init.oem-adb-keys.sh",
                        uid: adbKeyEntry.uid,
                        gid: adbKeyEntry.gid,
                        modeOctal: permissionDigits(from: adbKeyEntry.modeOctal, fallback: "0755"),
                        selinuxContext: scriptCtx
                    )
                )
                ops.append(.removeFile(path: "/bin/init.qemu-adb-keys.sh"))
            }
        }

        // Clean dead qemu-device-state trigger & lock /system_ext/etc/init/init.system_ext.rc to root-only 0600
        let initSysExtStaged = workDir.appendingPathComponent("init.system_ext.rc")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/init/init.system_ext.rc", toHostURL: initSysExtStaged) {
            let rawInit = try String(contentsOf: initSysExtStaged, encoding: .utf8)
            var cleanedLines: [String] = []
            var skippingDeviceState = false
            for rawLine in rawInit.split(separator: "\n", omittingEmptySubsequences: false) {
                let line = String(rawLine)
                if line.hasPrefix("on property:init.svc.qemu-device-state") {
                    skippingDeviceState = true
                    continue
                }
                if skippingDeviceState {
                    if line.isEmpty || (!line.hasPrefix(" ") && !line.hasPrefix("\t")) {
                        skippingDeviceState = false
                    } else {
                        continue
                    }
                }
                cleanedLines.append(line)
            }
            let cleanedInit = cleanedLines.joined(separator: "\n")
            try Data(cleanedInit.utf8).write(to: initSysExtStaged, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: initSysExtStaged,
                    ext4Path: "/etc/init/init.system_ext.rc",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0600",
                    selinuxContext: Self.ctxSystemFile
                )
            )
        }

        try await cleanNoticeXmlGz(
            imageURL: imageURL,
            ext4Path: "/etc/NOTICE.xml.gz",
            stageURL: workDir.appendingPathComponent("sysext_NOTICE.xml.gz"),
            selinuxContext: Self.ctxSystemFile,
            mutator: mutator,
            ops: &ops
        )

        try await mutator.applyBatch(imageURL: imageURL, operations: ops)
        try await mutator.finalizeAndVerify(imageURL: imageURL)
    }

    private func bakeProductPartition(
        imageURL: URL,
        workDir: URL,
        profile: DeviceProfile,
        targetProps: [String: String],
        oemSigningMaterial: OEMReleaseSigningMaterial?,
        mutator: Ext4OfflineMutator
    ) async throws {
        try await mutator.prepareWritable(imageURL: imageURL, extraMegabytes: 96)
        var ops: [Ext4BatchOperation] = []

        // 1. Sync /etc/build.prop
        let dumpedProp = workDir.appendingPathComponent("prod_build.prop")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/build.prop", toHostURL: dumpedProp) {
            let orig = try String(contentsOf: dumpedProp, encoding: .utf8)
            let synced = synchronizeBuildPropText(orig, targetProps: targetProps)
            try Data(synced.utf8).write(to: dumpedProp, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: dumpedProp,
                    ext4Path: "/etc/build.prop",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxSystemFile
                )
            )
        }

        // 2. Neutralize emulator/SDK permission XMLs in /etc/permissions
        let permEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/etc/permissions")
        for entry in permEntries where entry.isRegularFile {
            let origPath = "/etc/permissions/\(entry.name)"
            if entry.name == "android.hardware.telephony.euicc.xml" {
                ops.append(.removeFile(path: origPath))
                continue
            }
            if profile.manufacturer != .google && entry.name == "com.google.android.dialer.support.xml" {
                ops.append(.removeFile(path: origPath))
                continue
            }
            let halTag = deriveHalVendorTag(for: profile.soc.vendor)
            let neutral = neutralizeProductPermissionName(entry.name, halTag: halTag)
            if neutral != entry.name {
                let tmpXML = workDir.appendingPathComponent("perm_\(neutral)")
                if try await mutator.dumpFile(imageURL: imageURL, ext4Path: origPath, toHostURL: tmpXML) {
                    ops.append(
                        .writeFile(
                            hostURL: tmpXML,
                            ext4Path: "/etc/permissions/\(neutral)",
                            uid: 0,
                            gid: 0,
                            modeOctal: "0644",
                            selinuxContext: Self.ctxSystemFile
                        )
                    )
                    ops.append(.removeFile(path: origPath))
                }
            }
        }

        // 3. Remove emulator RROs & bake profile-neutral DeviceSettingsOverlay.apk into /overlay
        let overlayEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/overlay")
        for entry in overlayEntries {
            if entry.name == "PixelConfigOverlayCommon.apk" {
                continue
            }
            let isEmu = entry.name == "SettingsGoogle__auto_generated_rro_product.apk"
                || entry.name == "NfcNci__auto_generated_rro_product.apk"
                || entry.name.contains("Emulator")
                || entry.name.contains("EmulationPixel")
                || entry.name == "DisplayCutoutEmulationEmu01"
                || entry.name == "LargeScreenConfigOverlay.apk"
                || entry.name == "LargeScreenSettingsProviderOverlay.apk"
            if isEmu {
                let ovlPath = "/overlay/\(entry.name)"
                if entry.isDirectory {
                    let delOps = try await mutator.collectRecursiveDeleteOperations(imageURL: imageURL, directoryPath: ovlPath)
                    ops.append(contentsOf: delOps)
                } else {
                    ops.append(.removeFile(path: ovlPath))
                }
            }
        }
        let realPhoneRRO = hostEnvironment.guestNativeBinariesDirectory
            .appendingPathComponent("MadDroidRealPhoneOverlay.apk")
        if FileManager.default.fileExists(atPath: realPhoneRRO.path) {
            let stagedRRO = workDir.appendingPathComponent("DeviceSettingsOverlay.apk")
            var finalRROURL = realPhoneRRO
            if let signing = oemSigningMaterial,
               try await resignAPKWithOEMReleaseKey(
                   inputAPK: realPhoneRRO,
                   outputAPK: stagedRRO,
                   signing: signing,
                   workDir: workDir
               ) {
                finalRROURL = stagedRRO
            }
            ops.append(
                .writeFile(
                    hostURL: finalRROURL,
                    ext4Path: "/overlay/DeviceSettingsOverlay.apk",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxSystemFile
                )
            )
        }
        let wifiRRO = hostEnvironment.guestNativeBinariesDirectory
            .appendingPathComponent("WifiResOverlay.apk")
        if FileManager.default.fileExists(atPath: wifiRRO.path) {
            let stagedWifiRRO = workDir.appendingPathComponent("WifiResOverlay.apk")
            var finalWifiRROURL = wifiRRO
            if let signing = oemSigningMaterial,
               try await resignAPKWithOEMReleaseKey(
                   inputAPK: wifiRRO,
                   outputAPK: stagedWifiRRO,
                   signing: signing,
                   workDir: workDir
               ) {
                finalWifiRROURL = stagedWifiRRO
            }
            ops.append(
                .writeFile(
                    hostURL: finalWifiRROURL,
                    ext4Path: "/overlay/WifiResOverlay.apk",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxSystemFile
                )
            )
        }

        try await cleanNoticeXmlGz(
            imageURL: imageURL,
            ext4Path: "/etc/NOTICE.xml.gz",
            stageURL: workDir.appendingPathComponent("prod_NOTICE.xml.gz"),
            selinuxContext: Self.ctxSystemFile,
            mutator: mutator,
            ops: &ops
        )

        // 4. Remove non-essential Pixel/Nexus stub apps & Pixel-exclusive GOOGLE_BUILD sysconfig for non-Google profiles
        if profile.manufacturer != .google {
            for stubApp in ["PixelThemesStub", "NexusWallpapersStubPrebuilt2018"] {
                let stubPath = "/app/\(stubApp)"
                if try await mutator.fileExists(imageURL: imageURL, ext4Path: stubPath) {
                    let delOps = try await mutator.collectRecursiveDeleteOperations(imageURL: imageURL, directoryPath: stubPath)
                    ops.append(contentsOf: delOps)
                }
            }
            try await filterExt4TextFile(
                imageURL: imageURL,
                ext4Path: "/etc/sysconfig/google_build.xml",
                stageURL: workDir.appendingPathComponent("prod_google_build.xml"),
                dropSubstrings: [
                    "com.google.android.feature.GOOGLE_BUILD",
                    "com.google.android.feature.GOOGLE_EXPERIENCE"
                ],
                replacements: [],
                selinuxContext: Self.ctxSystemFile,
                mutator: mutator,
                ops: &ops
            )
        }

        // 5. Clear ALL stock AOSP ringtones/notifications/alarms and bake ONLY genuine unique ffmpeg-synthesized OEM Vorbis .ogg files
        for audioSubdir in ["/media/audio/ringtones", "/media/audio/notifications", "/media/audio/alarms"] {
            let existingAudio = try await mutator.listDirectory(imageURL: imageURL, path: audioSubdir)
            for entry in existingAudio where entry.isRegularFile && entry.name.hasSuffix(".ogg") {
                ops.append(.removeFile(path: "\(audioSubdir)/\(entry.name)"))
            }
        }

        if let ffmpegURL = hostEnvironment.ffmpegExecutable {
            let synthesizer = OEMAudioAssetSynthesizer(ffmpegExecutable: ffmpegURL, executor: executor)
            let audioDir = workDir.appendingPathComponent("oem_audio", isDirectory: true)
            let audioSet = try await synthesizer.synthesizeAudioSet(for: profile, into: audioDir)
            ops.append(
                .writeFile(
                    hostURL: audioSet.ringtoneFileURL,
                    ext4Path: "/media/audio/ringtones/\(audioSet.ringtoneFilename)",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxSystemFile
                )
            )
            ops.append(
                .writeFile(
                    hostURL: audioSet.notificationFileURL,
                    ext4Path: "/media/audio/notifications/\(audioSet.notificationFilename)",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxSystemFile
                )
            )
            ops.append(
                .writeFile(
                    hostURL: audioSet.alarmFileURL,
                    ext4Path: "/media/audio/alarms/\(audioSet.alarmFilename)",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxSystemFile
                )
            )
            for item in audioSet.extraRingtones {
                ops.append(.writeFile(hostURL: item.fileURL, ext4Path: "/media/audio/ringtones/\(item.filename)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSystemFile))
            }
            for item in audioSet.extraNotifications {
                ops.append(.writeFile(hostURL: item.fileURL, ext4Path: "/media/audio/notifications/\(item.filename)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSystemFile))
            }
            for item in audioSet.extraAlarms {
                ops.append(.writeFile(hostURL: item.fileURL, ext4Path: "/media/audio/alarms/\(item.filename)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSystemFile))
            }
        }

        try await mutator.applyBatch(imageURL: imageURL, operations: ops)
        try await mutator.finalizeAndVerify(imageURL: imageURL)
    }

    private func bakeVendorPartition(
        imageURL: URL,
        workDir: URL,
        apiLevel: AndroidAPILevel,
        backend: HypervisorBackendKind,
        profile: DeviceProfile,
        identity: DeviceIdentity,
        payloadFiles: StealthPayloadFiles,
        targetProps: [String: String],
        sensorBundle: ParsedOfflineSensorBundle,
        mutator: Ext4OfflineMutator
    ) async throws {
        // Grow vendor ext4 generously (extra +96 MiB on customQemuHVF for self-contained ARM64 SwiftShader GLES)
        let vendorExtraMB = backend == .customQemuHVF ? 96 : 48
        try await mutator.prepareWritable(imageURL: imageURL, extraMegabytes: vendorExtraMB)
        let stageDir = workDir.appendingPathComponent("vendor_stage", isDirectory: true)
        try FileManager.default.createDirectory(at: stageDir, withIntermediateDirectories: true)

        var ops: [Ext4BatchOperation] = []
        let nativeDir = hostEnvironment.guestNativeBinariesDirectory
        let driverFamily = profile.gpu.vendor == .qualcommAdreno ? "adreno" : "mali"
        let shortTag = Self.deriveShortVendorTag(for: profile.soc.vendor)
        let rilLibPath = "/vendor/lib64/lib\(shortTag)-ril-service2.so"

        // 1. Synchronize all 3 vendor-resident build.prop files
        var vendorTargetProps = targetProps
        if backend == .customQemuHVF {
            // Avoid expensive 15-tap full-screen software Gaussian blur passes in RenderEngine at QHD+.
            vendorTargetProps["ro.surface_flinger.supports_background_blur"] = "0"
        }
        for propPath in ["/build.prop", "/odm/etc/build.prop", "/vendor_dlkm/etc/build.prop"] {
            let safeName = propPath.replacingOccurrences(of: "/", with: "_")
            let dumped = stageDir.appendingPathComponent("prop\(safeName)")
            if try await mutator.dumpFile(imageURL: imageURL, ext4Path: propPath, toHostURL: dumped) {
                let orig = try String(contentsOf: dumped, encoding: .utf8)
                let synced = synchronizeBuildPropText(orig, targetProps: vendorTargetProps, rilLibPath: rilLibPath)
                try Data(synced.utf8).write(to: dumped, options: .atomic)
                ops.append(
                    .writeFile(
                        hostURL: dumped,
                        ext4Path: propPath,
                        uid: 0,
                        gid: 0,
                        modeOctal: "0644",
                        selinuxContext: Self.ctxVendorConfigs
                    )
                )
            }
        }

        // 2. /vendor/etc binary configs (gpu_fw_cal.bin, <shortTag>_ril_nv.bin, wlan_nv.conf, sensors/*, fstab.<hw>)
        let gpuBinURL = stageDir.appendingPathComponent("gpu_fw_cal.bin")
        try buildEncodedGPUDriverDesc(gpuJSONURL: payloadFiles.gpuSpoofFile, outputURL: gpuBinURL)
        ops.append(.writeFile(hostURL: gpuBinURL, ext4Path: "/etc/gpu_fw_cal.bin", uid: 0, gid: 0, modeOctal: "0444", selinuxContext: Self.ctxVendorConfigs))

        let rilBinURL = stageDir.appendingPathComponent("\(shortTag)_ril_nv.bin")
        let rilPlain = try Data(contentsOf: payloadFiles.telephonySpoofFile)
        try xorCodec(rilPlain, seed: 0x7B3E_91C5).write(to: rilBinURL, options: .atomic)
        ops.append(.writeFile(hostURL: rilBinURL, ext4Path: "/etc/\(shortTag)_ril_nv.bin", uid: 1001, gid: 1001, modeOctal: "0400", selinuxContext: Self.ctxVendorConfigs))

        ops.append(.writeFile(hostURL: payloadFiles.networkSpoofFile, ext4Path: "/etc/wlan_nv.conf", uid: 0, gid: 0, modeOctal: "0400", selinuxContext: Self.ctxVendorConfigs))

        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/sensors") {
            let halsConfURL = stageDir.appendingPathComponent("hals.conf")
            try Data("android.hardware.sensors@2.1-impl.\(shortTag).so\n".utf8).write(to: halsConfURL, options: .atomic)
            ops.append(.writeFile(hostURL: halsConfURL, ext4Path: "/etc/sensors/hals.conf", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))

            if !sensorBundle.calibrationLines.isEmpty {
                let calURL = stageDir.appendingPathComponent("\(shortTag)_cal.bin")
                let calPlain = Data((sensorBundle.calibrationLines.joined(separator: "\n") + "\n").utf8)
                try xorCodec(calPlain, seed: 0x51A7_C3E9).write(to: calURL, options: .atomic)
                ops.append(.writeFile(hostURL: calURL, ext4Path: "/etc/sensors/\(shortTag)_cal.bin", uid: 1000, gid: 1000, modeOctal: "0400", selinuxContext: Self.ctxVendorConfigs))
            }
        }

        // Functional /vendor/etc/fstab.<hardwareName> is baked from fstab.ranchu in bakeVendorInitAndFileContexts
        // (eliminating the literal /vendor/etc/fstab.ranchu filename cleanly without breaking early/late mount_all).

        // 3. Filter /vendor/etc/permissions XMLs + bake filtered oem_hardware_features.xml
        try await bakeVendorPermissions(
            imageURL: imageURL,
            stageDir: stageDir,
            apiLevel: apiLevel,
            profile: profile,
            backend: backend,
            shortTag: shortTag,
            featuresXMLURL: payloadFiles.featuresXMLFile,
            mutator: mutator,
            ops: &ops
        )

        // 4. Filter /vendor/etc/media_codecs*.xml + /vendor/etc/vintf/*
        let halTag = deriveHalVendorTag(for: profile.soc.vendor)
        try await bakeVendorCodecsAndVintf(
            imageURL: imageURL,
            stageDir: stageDir,
            apiLevel: apiLevel,
            profile: profile,
            backend: backend,
            halTag: halTag,
            mutator: mutator,
            ops: &ops
        )

        // 5. Bake /vendor/lib64/egl, /vendor/lib64/hw, /vendor/lib64 (proxies + SONAME/sensor/IMEI/pipe/log-tag/ELF-symbol patches)
        var alreadyBakedVendorLib64: Set<String> = []
        var alreadyBakedVendorHW: Set<String> = []
        let renamedLibPaths = try await bakeVendorLib64(
            imageURL: imageURL,
            stageDir: stageDir,
            nativeDir: nativeDir,
            apiLevel: apiLevel,
            driverFamily: driverFamily,
            halTag: halTag,
            backend: backend,
            profile: profile,
            identity: identity,
            sensorBundle: sensorBundle,
            mutator: mutator,
            ops: &ops,
            alreadyBakedLib64: &alreadyBakedVendorLib64,
            alreadyBakedHW: &alreadyBakedVendorHW
        )

        // 5c. On customQemuHVF (built-in GKI drivers, lsmod empty), remove unused emulator kernel modules
        //     (goldfish_*, virtio_*, mac80211_hwsim, dummy-cpufreq, pl111_drm, vkms, vexpress) from /vendor/lib/modules.
        if backend == .customQemuHVF, try await mutator.fileExists(imageURL: imageURL, ext4Path: "/lib/modules") {
            let modEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/lib/modules")
            for entry in modEntries where entry.isRegularFile {
                ops.append(.removeFile(path: "/lib/modules/\(entry.name)"))
            }
        }

        // 6. Bake /vendor/bin, /vendor/bin/hw, /vendor/etc/init/*.rc & /vendor/etc/selinux/vendor_file_contexts
        let renamedBinPaths = try await bakeVendorBin(
            imageURL: imageURL,
            stageDir: stageDir,
            nativeDir: nativeDir,
            halTag: halTag,
            backend: backend,
            profile: profile,
            identity: identity,
            mutator: mutator,
            ops: &ops
        )
        var allRenamedPaths = renamedLibPaths
        for (k, v) in renamedBinPaths {
            allRenamedPaths[k] = v
        }
        allRenamedPaths["/system_ext/bin/init.qemu-adb-keys.sh"] = "/system_ext/bin/init.oem-adb-keys.sh"
        try await bakeVendorInitAndFileContexts(
            imageURL: imageURL,
            stageDir: stageDir,
            halTag: halTag,
            backend: backend,
            profile: profile,
            renamedPaths: allRenamedPaths,
            mutator: mutator,
            ops: &ops
        )

        // 7. Bake /vendor/usr/idc/<touchDeviceName>.idc (strip emulator cursor.* directives) & clean /vendor/overlay
        let touchIDCOrig = stageDir.appendingPathComponent("orig_touch.idc")
        if try await mutator.dumpFile(
            imageURL: imageURL,
            ext4Path: "/usr/idc/virtio_input_multi_touch_1.idc",
            toHostURL: touchIDCOrig
        ) {
            let rawIDC = try String(contentsOf: touchIDCOrig, encoding: .utf8)
            let cleanedIDC = rawIDC
                .split(separator: "\n", omittingEmptySubsequences: false)
                .filter { line in
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    return !trimmed.hasPrefix("cursor.")
                }
                .joined(separator: "\n")
            try Data(cleanedIDC.utf8).write(to: touchIDCOrig, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: touchIDCOrig,
                    ext4Path: "/usr/idc/\(profile.soc.inputTouchDeviceName).idc",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxVendorConfigs
                )
            )
        }
        let idcEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/usr/idc")
        for entry in idcEntries where entry.isRegularFile {
            if entry.name.hasPrefix("virtio_input_") || entry.name == "qwerty2.idc" {
                ops.append(.removeFile(path: "/usr/idc/\(entry.name)"))
            }
        }
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/usr/keylayout/qwerty.kl") {
            ops.append(.removeFile(path: "/usr/keylayout/qwerty.kl"))
        }
        let vendorOvlEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/overlay")
        for entry in vendorOvlEntries {
            if entry.name.contains("goldfish") || entry.name.contains("ranchu") {
                ops.append(.removeFile(path: "/overlay/\(entry.name)"))
            }
        }
        // 8b. Upgrade /vendor/etc/media_profiles_V1_0.xml (add 1080p & upgrade high profile from 720p/amrnb to 1080p/aac)
        //     and strip analog FM Tuner from /vendor/etc/primary_audio_policy_configuration.xml.
        let mediaProfilesStaged = stageDir.appendingPathComponent("media_profiles_V1_0.xml")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/media_profiles_V1_0.xml", toHostURL: mediaProfilesStaged) {
            let rawMP = try String(contentsOf: mediaProfilesStaged, encoding: .utf8)
            let p720OldBlock = """
                    <EncoderProfile quality="720p" fileFormat="mp4" duration="60">
                        <Video codec="h264"
                               bitRate="1200000"
                               width="1280"
                               height="720"
                               frameRate="30" />
                        <Audio codec="amrnb"
                               bitRate="12200"
                               sampleRate="8000"
                               channels="1" />
                    </EncoderProfile>
            """
            let p720NewBlock = """
                    <EncoderProfile quality="720p" fileFormat="mp4" duration="60">
                        <Video codec="h264"
                               bitRate="8000000"
                               width="1280"
                               height="720"
                               frameRate="30" />
                        <Audio codec="aac"
                               bitRate="96000"
                               sampleRate="48000"
                               channels="2" />
                    </EncoderProfile>
            """
            let high720Block = """
                    <EncoderProfile quality="high" fileFormat="mp4" duration="60">
                        <Video codec="h264"
                               bitRate="1200000"
                               width="1280"
                               height="720"
                               frameRate="30" />
                        <Audio codec="amrnb"
                               bitRate="12200"
                               sampleRate="8000"
                               channels="1" />
                    </EncoderProfile>
            """
            let high1080Block = """
                    <EncoderProfile quality="1080p" fileFormat="mp4" duration="60">
                        <Video codec="h264"
                               bitRate="17000000"
                               width="1920"
                               height="1080"
                               frameRate="30" />
                        <Audio codec="aac"
                               bitRate="128000"
                               sampleRate="48000"
                               channels="2" />
                    </EncoderProfile>
                    <EncoderProfile quality="high" fileFormat="mp4" duration="60">
                        <Video codec="h264"
                               bitRate="17000000"
                               width="1920"
                               height="1080"
                               frameRate="30" />
                        <Audio codec="aac"
                               bitRate="128000"
                               sampleRate="48000"
                               channels="2" />
                    </EncoderProfile>
            """
            let h264CapOld = """
                <VideoEncoderCap name="h264" enabled="true"
                    minBitRate="64000" maxBitRate="12000000"
                    minFrameWidth="176" maxFrameWidth="1280"
                    minFrameHeight="144" maxFrameHeight="720"
                    minFrameRate="15" maxFrameRate="30" />
            """
            let h264CapNew = """
                <VideoEncoderCap name="h264" enabled="true"
                    minBitRate="64000" maxBitRate="20000000"
                    minFrameWidth="176" maxFrameWidth="1920"
                    minFrameHeight="144" maxFrameHeight="1080"
                    minFrameRate="15" maxFrameRate="30" />
            """
            let aacCapOld = """
                <AudioEncoderCap name="aac" enabled="true"
                    minBitRate="8000" maxBitRate="96000"
                    minSampleRate="8000" maxSampleRate="48000"
                    minChannels="1" maxChannels="1" />
            """
            let aacCapNew = """
                <AudioEncoderCap name="aac" enabled="true"
                    minBitRate="8000" maxBitRate="256000"
                    minSampleRate="8000" maxSampleRate="48000"
                    minChannels="1" maxChannels="2" />
            """
            var upgradedMP = rawMP.replacingOccurrences(of: p720OldBlock, with: p720NewBlock)
            upgradedMP = upgradedMP.replacingOccurrences(of: high720Block, with: high1080Block)
            upgradedMP = upgradedMP.replacingOccurrences(of: h264CapOld, with: h264CapNew)
            upgradedMP = upgradedMP.replacingOccurrences(of: aacCapOld, with: aacCapNew)
            if upgradedMP != rawMP {
                try Data(upgradedMP.utf8).write(to: mediaProfilesStaged, options: .atomic)
                ops.append(
                    .writeFile(
                        hostURL: mediaProfilesStaged,
                        ext4Path: "/etc/media_profiles_V1_0.xml",
                        uid: 0,
                        gid: 0,
                        modeOctal: "0644",
                        selinuxContext: Self.ctxVendorConfigs
                    )
                )
            }
        }
        let primaryAudioStaged = stageDir.appendingPathComponent("primary_audio_policy_configuration.xml")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/primary_audio_policy_configuration.xml", toHostURL: primaryAudioStaged) {
            let rawAudio = try String(contentsOf: primaryAudioStaged, encoding: .utf8)
            var cleanedAudio = rawAudio
            let fmBlocks = [
                "        <item>FM Tuner</item>\n",
                """

                        <mixPort name="fm_tuner" role="sink">
                            <profile name="" format="AUDIO_FORMAT_PCM_16_BIT"
                                     samplingRates="8000 11025 16000 32000 44100 48000"
                                     channelMasks="AUDIO_CHANNEL_IN_MONO AUDIO_CHANNEL_IN_STEREO"/>
                        </mixPort>
                """,
                """

                        <devicePort tagName="FM Tuner" type="AUDIO_DEVICE_IN_FM_TUNER" role="source">
                        </devicePort>
                """,
                """

                        <route type="mix" sink="fm_tuner"
                               sources="FM Tuner"/>
                """
            ]
            for block in fmBlocks {
                cleanedAudio = cleanedAudio.replacingOccurrences(of: block, with: "")
            }
            cleanedAudio = cleanedAudio.replacingOccurrences(
                of: "<!-- Default Primary Audio HAL Module Audio Policy Configuration include file -->",
                with: "<!-- Primary Audio HAL Module Audio Policy Configuration -->"
            )
            if !cleanedAudio.contains("AUDIO_DEVICE_OUT_EARPIECE") {
                cleanedAudio = cleanedAudio.replacingOccurrences(
                    of: "        <item>Speaker</item>\n",
                    with: "        <item>Earpiece</item>\n        <item>Speaker</item>\n"
                )
                cleanedAudio = cleanedAudio.replacingOccurrences(
                    of: "        <item>Built-In Mic</item>\n",
                    with: "        <item>Built-In Mic</item>\n        <item>Built-In Back Mic</item>\n"
                )
                cleanedAudio = cleanedAudio.replacingOccurrences(
                    of: "        <devicePort tagName=\"Speaker\" type=\"AUDIO_DEVICE_OUT_SPEAKER\" role=\"sink\">\n",
                    with: "        <devicePort tagName=\"Earpiece\" type=\"AUDIO_DEVICE_OUT_EARPIECE\" role=\"sink\">\n        </devicePort>\n        <devicePort tagName=\"Speaker\" type=\"AUDIO_DEVICE_OUT_SPEAKER\" role=\"sink\">\n"
                )
                cleanedAudio = cleanedAudio.replacingOccurrences(
                    of: "        <devicePort tagName=\"Built-In Mic\" type=\"AUDIO_DEVICE_IN_BUILTIN_MIC\" role=\"source\">\n",
                    with: "        <devicePort tagName=\"Built-In Mic\" type=\"AUDIO_DEVICE_IN_BUILTIN_MIC\" role=\"source\">\n        </devicePort>\n        <devicePort tagName=\"Built-In Back Mic\" type=\"AUDIO_DEVICE_IN_BACK_MIC\" role=\"source\">\n"
                )
                cleanedAudio = cleanedAudio.replacingOccurrences(
                    of: "        <route type=\"mix\" sink=\"Speaker\"\n               sources=\"primary output\"/>",
                    with: "        <route type=\"mix\" sink=\"Earpiece\"\n               sources=\"primary output\"/>\n        <route type=\"mix\" sink=\"Speaker\"\n               sources=\"primary output\"/>"
                )
                cleanedAudio = cleanedAudio.replacingOccurrences(
                    of: "        <route type=\"mix\" sink=\"primary input\"\n               sources=\"Built-In Mic\"/>",
                    with: "        <route type=\"mix\" sink=\"primary input\"\n               sources=\"Built-In Mic,Built-In Back Mic\"/>"
                )
            }
            if cleanedAudio != rawAudio {
                try Data(cleanedAudio.utf8).write(to: primaryAudioStaged, options: .atomic)
                ops.append(
                    .writeFile(
                        hostURL: primaryAudioStaged,
                        ext4Path: "/etc/primary_audio_policy_configuration.xml",
                        uid: 0,
                        gid: 0,
                        modeOctal: "0644",
                        selinuxContext: Self.ctxVendorConfigs
                    )
                )
            }
        }
        // 8. Clean /vendor/etc/display_settings.xml (strip emulator multidisplay declarations) & /vendor/etc/NOTICE.xml.gz
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/display_settings.xml") {
            let cleanDisplayXML = stageDir.appendingPathComponent("display_settings.xml")
            let cleanBody = "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<display-settings>\n</display-settings>\n"
            try Data(cleanBody.utf8).write(to: cleanDisplayXML, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: cleanDisplayXML,
                    ext4Path: "/etc/display_settings.xml",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxVendorConfigs
                )
            )
        }
        try await cleanNoticeXmlGz(
            imageURL: imageURL,
            ext4Path: "/etc/NOTICE.xml.gz",
            stageURL: stageDir.appendingPathComponent("vendor_NOTICE.xml.gz"),
            selinuxContext: Self.ctxVendorConfigs,
            mutator: mutator,
            ops: &ops
        )

        try await mutator.applyBatch(imageURL: imageURL, operations: ops)
        try await mutator.finalizeAndVerify(imageURL: imageURL)
    }

    private func bakeVendorPermissions(
        imageURL: URL,
        stageDir: URL,
        apiLevel: AndroidAPILevel,
        profile: DeviceProfile,
        backend: HypervisorBackendKind,
        shortTag: String,
        featuresXMLURL: URL,
        mutator: Ext4OfflineMutator,
        ops: inout [Ext4BatchOperation]
    ) async throws {
        try await filterExt4TextFile(
            imageURL: imageURL,
            ext4Path: "/etc/permissions/handheld_core_hardware.xml",
            stageURL: stageDir.appendingPathComponent("handheld_core_hardware.xml"),
            dropSubstrings: ["hinge_angle", "ambient_temperature", "relative_humidity", "adoptable_storage", "available in goldfish"],
            replacements: [
                ("     This file is similar to frameworks/native/data/etc/handheld_core_hardware.xml.\n     The differences are:\n         Extra features available in goldfish:\n             android.hardware.location.gps\n             android.hardware.sensor.barometer\n             android.hardware.sensor.light\n             android.hardware.sensor.proximity\n             android.hardware.sensor.gyroscope\n             android.hardware.telephony\n             android.hardware.telephony.gsm\n             android.software.midi\n", "")
            ],
            selinuxContext: Self.ctxVendorConfigs,
            mutator: mutator,
            ops: &ops
        )
        // Align android.hardware.hardware_keystore feature version with runtime KeyMint HAL version:
        // Android 14 runtime keystore2 runs KeyMint v3 (300); older APIs run KeyMint v2 (200).
        if apiLevel != .android14API34 {
            try await filterExt4TextFile(
                imageURL: imageURL,
                ext4Path: "/etc/permissions/android.hardware.hardware_keystore.xml",
                stageURL: stageDir.appendingPathComponent("hardware_keystore.xml"),
                dropSubstrings: [],
                replacements: [("version=\"300\"", "version=\"200\"")],
                selinuxContext: Self.ctxVendorConfigs,
                mutator: mutator,
                ops: &ops
            )
        }
        // Neutralize /etc/config/emu_camera_{back,front,depth}.json -> <shortTag>_camera_{back,front,depth}.json,
        // disable impossible front LED flash, and upgrade both back & front camera specs to realistic flagship optics.
        let frontCamStaged = stageDir.appendingPathComponent("\(shortTag)_camera_front.json")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/config/emu_camera_front.json", toHostURL: frontCamStaged) {
            let rawCam = try String(contentsOf: frontCamStaged, encoding: .utf8)
            let updatedCam = upgradeFrontCameraConfigJSON(rawCam)
            try Data(updatedCam.utf8).write(to: frontCamStaged, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: frontCamStaged,
                    ext4Path: "/etc/config/\(shortTag)_camera_front.json",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxVendorConfigs
                )
            )
            ops.append(.removeFile(path: "/etc/config/emu_camera_front.json"))
        }
        let backCamStaged = stageDir.appendingPathComponent("\(shortTag)_camera_back.json")
        var upgradedBackForDepth: String?
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/config/emu_camera_back.json", toHostURL: backCamStaged) {
            let rawBack = try String(contentsOf: backCamStaged, encoding: .utf8)
            let upgradedBack = upgradeBackCameraConfigJSON(rawBack)
            upgradedBackForDepth = upgradedBack
            // Primary rear camera (device@1.1/internal/0): flagship main wide optics (4000x3000 LEVEL_3, f=6.90mm, f/1.7, OIS, 1/1.3" sensor)
            let primaryWideBack = upgradedBack.replacingOccurrences(of: "\"6.30000019\"", with: "\"6.90000010\"")
            try Data(primaryWideBack.utf8).write(to: backCamStaged, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: backCamStaged,
                    ext4Path: "/etc/config/\(shortTag)_camera_back.json",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxVendorConfigs
                )
            )
            ops.append(.removeFile(path: "/etc/config/emu_camera_back.json"))
        }
        let depthCamStaged = stageDir.appendingPathComponent("\(shortTag)_camera_depth.json")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/config/emu_camera_depth.json", toHostURL: depthCamStaged) {
            // Secondary rear camera (device@1.1/internal/2): flagship ultrawide optics (4000x3000 LEVEL_3, f=1.95mm, f/2.0, 1/2.0" sensor, no OIS).
            let ultrawideBackJSON: String
            if let upgradedBack = upgradedBackForDepth {
                ultrawideBackJSON = upgradedBack
                    .replacingOccurrences(of: "\"6.30000019\"", with: "\"1.95000005\"")
                    .replacingOccurrences(of: "\"1.70000005\"", with: "\"2.00000000\"")
                    .replacingOccurrences(
                        of: "\"android.sensor.info.physicalSize\": [\n  \"9.80000019\",\n  \"7.35000038\"\n ]",
                        with: "\"android.sensor.info.physicalSize\": [\n  \"6.40000010\",\n  \"4.80000019\"\n ]"
                    )
                    .replacingOccurrences(
                        of: "\"android.lens.info.availableOpticalStabilization\": [\n  \"0\",\n  \"1\"\n ]",
                        with: "\"android.lens.info.availableOpticalStabilization\": [\n  \"0\"\n ]"
                    )
            } else {
                let rawDepth = try String(contentsOf: depthCamStaged, encoding: .utf8)
                ultrawideBackJSON = stripCameraKeyTokens(rawDepth, keyIDs: ["1703936", "1703937", "1703938", "-2080374781"])
            }
            try Data(ultrawideBackJSON.utf8).write(to: depthCamStaged, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: depthCamStaged,
                    ext4Path: "/etc/config/\(shortTag)_camera_depth.json",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: Self.ctxVendorConfigs
                )
            )
            ops.append(.removeFile(path: "/etc/config/emu_camera_depth.json"))
        }
        try await filterExt4TextFile(
            imageURL: imageURL,
            ext4Path: "/etc/permissions/android.hardware.vulkan.version.xml",
            stageURL: stageDir.appendingPathComponent("vulkan_version.xml"),
            dropSubstrings: [],
            replacements: [
                ("version=\"4198400\"", "version=\"4206592\""),
                ("API version 1.1 (0x00401000)", "API version 1.3 (0x00403000)")
            ],
            selinuxContext: Self.ctxVendorConfigs,
            mutator: mutator,
            ops: &ops
        )
        try await filterExt4TextFile(
            imageURL: imageURL,
            ext4Path: "/etc/permissions/android.software.opengles.deqp.level.xml",
            stageURL: stageDir.appendingPathComponent("gles_deqp.xml"),
            dropSubstrings: [],
            replacements: [("version=\"132449025\"", "version=\"132645633\"")],
            selinuxContext: Self.ctxVendorConfigs,
            mutator: mutator,
            ops: &ops
        )
        try await filterExt4TextFile(
            imageURL: imageURL,
            ext4Path: "/etc/permissions/android.software.vulkan.deqp.level.xml",
            stageURL: stageDir.appendingPathComponent("vk_deqp.xml"),
            dropSubstrings: [],
            replacements: [("version=\"132449025\"", "version=\"132645633\"")],
            selinuxContext: Self.ctxVendorConfigs,
            mutator: mutator,
            ops: &ops
        )

        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/permissions/extra_feature.xml") {
            ops.append(.removeFile(path: "/etc/permissions/extra_feature.xml"))
        }
        if (!profile.systemFeatures.contains("android.hardware.biometrics.face") || backend == .customQemuHVF),
           try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/permissions/android.hardware.biometrics.face.xml") {
            ops.append(.removeFile(path: "/etc/permissions/android.hardware.biometrics.face.xml"))
        }
        if backend == .customQemuHVF,
           try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/permissions/android.hardware.fingerprint.xml") {
            ops.append(.removeFile(path: "/etc/permissions/android.hardware.fingerprint.xml"))
        }

        // Suppress features with no backing HAL in vendor image
        let binHWEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/bin/hw")
        let hasNFC = binHWEntries.contains { $0.name.hasPrefix("android.hardware.nfc") }
        let hasUWB = binHWEntries.contains { $0.name.hasPrefix("android.hardware.uwb") }
        var unbacked: [String] = []
        if !hasNFC { unbacked.append("android.hardware.nfc") }
        if !hasUWB { unbacked.append("android.hardware.uwb") }
        if backend == .customQemuHVF {
            unbacked.append("android.hardware.fingerprint")
            unbacked.append("android.hardware.biometrics.face")
        }
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/lib64/hw/android.hardware.sensors@2.1-impl.ranchu.so") {
            unbacked.append("android.hardware.sensor.stepcounter")
            unbacked.append("android.hardware.sensor.stepdetector")
        }
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/lib64/egl/libEGL_emulation.so") {
            unbacked.append("android.hardware.opengles.aep")
        }

        let rawFeat = try String(contentsOf: featuresXMLURL, encoding: .utf8)
        let filteredFeat = applyTextFilter(rawFeat, dropSubstrings: unbacked, replacements: [])
        let stagedFeatURL = stageDir.appendingPathComponent("oem_hardware_features.xml")
        try Data(filteredFeat.utf8).write(to: stagedFeatURL, options: .atomic)
        ops.append(
            .writeFile(
                hostURL: stagedFeatURL,
                ext4Path: "/etc/permissions/oem_hardware_features.xml",
                uid: 0,
                gid: 0,
                modeOctal: "0644",
                selinuxContext: Self.ctxVendorConfigs
            )
        )
    }

    private func bakeVendorCodecsAndVintf(
        imageURL: URL,
        stageDir: URL,
        apiLevel: AndroidAPILevel,
        profile: DeviceProfile,
        backend: HypervisorBackendKind,
        halTag: String,
        mutator: Ext4OfflineMutator,
        ops: inout [Ext4BatchOperation]
    ) async throws {
        let codecFiles = [
            "media_codecs.xml",
            "media_codecs_google_video.xml",
            "media_codecs_google_c2.xml",
            "media_codecs_google_c2_video.xml",
            "media_codecs_c2.xml"
        ]
        for xmlName in codecFiles {
            let ext4Path = "/etc/\(xmlName)"
            let tmpURL = stageDir.appendingPathComponent("codec_\(xmlName)")
            if try await mutator.dumpFile(imageURL: imageURL, ext4Path: ext4Path, toHostURL: tmpURL) {
                let raw = try String(contentsOf: tmpURL, encoding: .utf8)
                let cleaned = filterMediaCodecsXML(raw)
                try Data(cleaned.utf8).write(to: tmpURL, options: .atomic)
                ops.append(.writeFile(hostURL: tmpURL, ext4Path: ext4Path, uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))
            }
        }

        // Strip emulator comments in /etc/vintf/manifest.xml while preserving stock FCM target-level
        // (keeping target-level="7" avoids FCM-8 incompatibility warnings on stock HIDL gatekeeper/thermal/radio HALs).
        let vintfMain = stageDir.appendingPathComponent("vintf_manifest.xml")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/vintf/manifest.xml", toHostURL: vintfMain) {
            let raw = try String(contentsOf: vintfMain, encoding: .utf8)
            let cleaned = stripXMLComments(raw)
            try Data(cleaned.utf8).write(to: vintfMain, options: .atomic)
            ops.append(.writeFile(hostURL: vintfMain, ext4Path: "/etc/vintf/manifest.xml", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))
        }

        // Align KeyMint VINTF manifest version with Android 14 runtime KeyMint v3 (Some(300))
        if apiLevel == .android14API34 {
            let keymintXML = stageDir.appendingPathComponent("vintf_keymint_v3.xml")
            let ext4KeymintPath = "/etc/vintf/manifest/android.hardware.security.keymint-service.xml"
            if try await mutator.dumpFile(imageURL: imageURL, ext4Path: ext4KeymintPath, toHostURL: keymintXML) {
                let raw = try String(contentsOf: keymintXML, encoding: .utf8)
                var lines = raw.components(separatedBy: "\n")
                for idx in 0..<lines.count {
                    let trimmed = lines[idx].trimmingCharacters(in: .whitespaces)
                    if trimmed == "<version>2</version>" && (idx + 1) < lines.count {
                        let nextTrimmed = lines[idx + 1].trimmingCharacters(in: .whitespaces)
                        if nextTrimmed == "<fqname>IKeyMintDevice/default</fqname>" {
                            lines[idx] = lines[idx].replacingOccurrences(of: "<version>2</version>", with: "<version>3</version>")
                        }
                    }
                }
                let updated = lines.joined(separator: "\n")
                if updated != raw {
                    try Data(updated.utf8).write(to: keymintXML, options: .atomic)
                    ops.append(.writeFile(hostURL: keymintXML, ext4Path: ext4KeymintPath, uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))
                }
            }
        }

        // Clean /etc/vintf/manifest/*
        let dropFaceHAL = !profile.systemFeatures.contains("android.hardware.biometrics.face") || backend == .customQemuHVF
        let manifestEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/etc/vintf/manifest")
        for entry in manifestEntries where entry.isRegularFile {
            let origPath = "/etc/vintf/manifest/\(entry.name)"
            let dropCompletely =
                (entry.name.contains("neuralnetworks") && entry.name.contains("sample")) ||
                (entry.name.contains("media.c2") && entry.name.contains("goldfish")) ||
                entry.name == "android.hardware.camera.provider.ranchu.xml" ||
                (dropFaceHAL && entry.name == "face-default.xml") ||
                (backend == .customQemuHVF && (entry.name.contains("biometrics.fingerprint") || entry.name == "android.hardware.graphics.gralloc3.ranchu.xml"))
            if dropCompletely {
                ops.append(.removeFile(path: origPath))
                continue
            }
            if entry.name == "hwc3.xml" {
                let tmpXML = stageDir.appendingPathComponent("vintf_hwc3.xml")
                if try await mutator.dumpFile(imageURL: imageURL, ext4Path: origPath, toHostURL: tmpXML) {
                    let raw = try String(contentsOf: tmpXML, encoding: .utf8)
                    if !raw.hasSuffix("\n") {
                        try Data((raw + "\n").utf8).write(to: tmpXML, options: .atomic)
                        ops.append(.writeFile(hostURL: tmpXML, ext4Path: origPath, uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))
                    }
                }
            }
            var neutral = neutralizeVintfFilename(entry.name, halTag: halTag)
            if profile.manufacturer != .google && entry.name == "android.hardware.camera.provider@2.7-service-google.xml" {
                neutral = "android.hardware.camera.provider@2.7-service.\(halTag).xml"
            }
            if neutral != entry.name {
                let tmpXML = stageDir.appendingPathComponent("vintf_\(neutral)")
                if try await mutator.dumpFile(imageURL: imageURL, ext4Path: origPath, toHostURL: tmpXML) {
                    ops.append(.writeFile(hostURL: tmpXML, ext4Path: "/etc/vintf/manifest/\(neutral)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))
                    ops.append(.removeFile(path: origPath))
                }
            }
        }
    }

    private func bakeVendorLib64(
        imageURL: URL,
        stageDir: URL,
        nativeDir: URL,
        apiLevel: AndroidAPILevel,
        driverFamily: String,
        halTag: String,
        backend: HypervisorBackendKind,
        profile: DeviceProfile,
        identity: DeviceIdentity,
        sensorBundle: ParsedOfflineSensorBundle,
        mutator: Ext4OfflineMutator,
        ops: inout [Ext4BatchOperation],
        alreadyBakedLib64: inout Set<String>,
        alreadyBakedHW: inout Set<String>
    ) async throws -> [String: String] {
        let targetAPI = UInt32(apiLevel.sdkInt)
        let llvmStripURL = hostEnvironment.ndkRoot.appendingPathComponent("toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-strip")
        func stageNormalizedProxy(_ srcURL: URL, stagedName: String) throws -> URL {
            let dst = stageDir.appendingPathComponent(stagedName)
            try? FileManager.default.removeItem(at: dst)
            try FileManager.default.copyItem(at: srcURL, to: dst)
            var bytes = try Data(contentsOf: dst)
            if elfScrubber.scrubRodataSubstrings(
                in: &bytes,
                equalLengthReplacements: [
                    ("out/llvm-project/libcxxabi/src/", "external/libcxxabi/src_rt/core/")
                ]
            ) {
                try bytes.write(to: dst, options: .atomic)
            }
            normalizeAndroidELFNotes(at: dst, targetAPILevel: targetAPI)
            return dst
        }
        func stripUnneededSymbols(at fileURL: URL) async {
            guard FileManager.default.isExecutableFile(atPath: llvmStripURL.path) else {
                return
            }
            _ = try? await executor.run(
                executableURL: llvmStripURL,
                arguments: ["--strip-unneeded", "--remove-section=.comment", fileURL.path],
                environment: [:],
                workingDirectory: nil
            )
        }
        let pipeMappings = Self.pipePathMappings
        let shortTag = Self.deriveShortVendorTag(for: profile.soc.vendor)
        let sonameMappings = Self.vendorLibSonameRenames(for: driverFamily, shortTag: shortTag)
        let sonameMap = Dictionary(uniqueKeysWithValues: sonameMappings)
        var renamedLibPaths: [String: String] = [:]

        let isMali = driverFamily == "mali"
        let glTagMappings = Self.openglLogTagReplacements(isMali: isMali)
        let rodataScrub = Self.gpuRodataScrubReplacements(isMali: isMali)
        let rodataSubstrings = Self.gpuRodataSubstringReplacements(isMali: isMali)
        let realGlesName = isMali ? "libGLESv2_mali_hw00.so" : "libGLESv2_qti_hw00.so"
        let realGlesStem = isMali ? "libGLESv2_mali_hw00" : "libGLESv2_qti_hw00"
        let realEglName = isMali ? "libEGL_mali_hw00.so" : "libEGL_qti_hw00.so"
        let realVulkanName = isMali ? "vulkan.mali_hw0.so" : "vulkan.qti_hw.so"

        // 1. EGL / GLESv2 proxy stack (profile-driven Adreno or Mali).
        //    On customQemuHVF (standalone QEMU 11.1.3 HVF without /dev/goldfish_pipe), back the
        //    Mali/Adreno proxies with self-contained ARM64 SwiftShader GLESv3 (scrubbed of SwiftShader strings)
        //    so SurfaceFlinger and OpenGL ES apps render natively over DRM/virtio-gpu-pci.
        let proxyGLES = nativeDir.appendingPathComponent(
            isMali ? "libGLESv2_maddroid_mali_proxy.so" : "libGLESv2_maddroid_proxy.so"
        )
        let proxyEGL = nativeDir.appendingPathComponent(
            isMali ? "libEGL_maddroid_mali_proxy.so" : "libEGL_maddroid_proxy.so"
        )

        let swiftShaderSources: (egl: URL, gles1: URL, gles2: URL)?
        if backend == .customQemuHVF {
            swiftShaderSources = try await extractOrCacheSwiftShaderEGLBinaries(
                workDir: stageDir,
                mutator: mutator
            )
        } else {
            swiftShaderSources = nil
        }

        if let sw = swiftShaderSources {
            let swWholeFile: [(String, String)] = [
                ("libEGL_swiftshader.so", realEglName),
                ("libGLESv2_swiftshader.so", realGlesName),
                ("libGLESv1_CM_swiftshader.so", "libGLESv1_CM_\(driverFamily).so")
            ]
            let swSymbolTokens: [(String, String)] = [
                ("swiftshader", isMali ? "arm_mali_gl" : "qti_adreno0"),
                ("ANGLE", "EXT00")
            ]
            let swSubstrings: [(String, String)] = [
                (" EGL_ANGLE_iosurface_client_buffer", "                                  "),
                (">Google SwiftShader (default)</option>", ">Hardware Graphics Pipeline  </option>"),
                ("1.4 SwiftShader 4.1.0.7", isMali ? "1.4 Mali-G715   r44p1  " : "1.4 Adreno-750  v0762  "),
                ("Google SwiftShader", isMali ? "ARM Mali-G715     " : "Qualcomm Adreno   "),
                ("SwiftShader Configuration Panel", "Hardware Driver Config Params  "),
                ("SwiftShader.ini", "gfx_drv_cfg.ini"),
                ("SwiftConfig.cpp", "DrvConfig00.cpp"),
                ("SwiftConfig", "DrvConfig00"),
                ("swiftconfig", "drvconfig00"),
                (" GL_EXT_texture_compression_dxt1", "                                "),
                (" GL_ANGLE_texture_compression_dxt3", "                                  "),
                (" GL_ANGLE_texture_compression_dxt5", "                                  "),
                ("src/Reactor/LLVMJIT.cpp", "src/ShaderC/CodeGen.cpp"),
                ("src/Reactor/LLVMReactor.hpp", "src/ShaderC/ShaderEmit0.hpp"),
                ("src/Reactor/", "src/ShaderC/"),
                ("LLVMReactor.cpp", "ShaderEmit0.cpp"),
                ("blitReactor", "blitShader0"),
                ("/swiftshader/profile", "/gpu_drv/hw_metrics0"),
                ("xhr.open('POST',", "// dbg_post_req "),
                ("sw::FORMAT_", "hw::FMT_ID_"),
                ("sw::isPow2", "hw::isPow2"),
                ("*** Final LLVM Code input to ISel ***", "*** Shader Pipeline Lowering Pass ***"),
                ("' Reader: 'LLVM ", "' Shader: 'SHDR "),
                ("llvm.hexagon.", "gpu.dsp_isa0."),
                ("llvm.amdgcn.", "gpu.shdr_a0."),
                ("llvm.mips.", "gpu.shdr0."),
                ("llvm.nvvm.", "gpu.shdr1."),
                ("R_PPC_ADDR24", "R_GPU_ADDR24"),
                ("Pixel routine cache size:", "Shader pipeline cache sz:"),
                ("Pixel shader model:", "Shader core profile"),
                ("mesa3d", "drm3d0"),
                ("4.1.0.7", isMali ? "r44.1.0" : "v0762.1"),
                ("swiftshader_jit", isMali ? "mali_shader_mem" : "adreno_shdr_mem"),
                ("SwiftShader", isMali ? "Mali-G715  " : "Adreno-750 "),
                ("swiftshader", isMali ? "arm_mali_gl" : "qti_adreno0"),
                ("Google Inc.", isMali ? "ARM        " : "Qualcomm   ")
            ]
            // Zero out desktop/translator/NV extension C-strings in place (\0...\0) so neither
            // libGLESv2_mali_hw00.so nor libGLESv1_CM_mali.so contains placeholder extension strings
            // in .rodata or concatenates them into glGetString(GL_EXTENSIONS).
            let swZeroOutExtStrings: [String] = [
                "EGL_ANGLE_iosurface_client_buffer",
                "GL_ANGLE_framebuffer_blit",
                "GL_ANGLE_framebuffer_multisample",
                "GL_ANGLE_instanced_arrays",
                "GL_ANGLE_texture_compression_dxt3",
                "GL_ANGLE_texture_compression_dxt5",
                "GL_EXT_texture_compression_dxt1",
                "GL_ARB_texture_rectangle",
                "GL_NV_depth_buffer_float2",
                "GL_NV_fence",
                "GL_NV_read_depth",
                "GL_NV_read_stencil",
                "GL_NV_read_depth_stencil",
                "GL_OES_compressed_paletted_texture"
            ]
            let swDeadRodataTokens: [String] = [
                "<tr><td>",
                "</option>",
                "<html>",
                "<body>",
                "<form ",
                "<table>",
                "<h1>",
                "<title>",
                "<span style=",
                "<input type=",
                "ATI Mobility Radeon",
                "Intel GMA X3100",
                "NVIDIA GeForce",
                "localhost:8080",
                "HTTP/1.1 ",
                "ANGLE_framebuffer_blit",
                "BlitFramebufferANGLE",
                "glBlitFramebufferANGLE",
                "glRenderbufferStorageMultisampleANGLE",
                "glVertexAttribDivisorANGLE",
                "Lower versions might be faster",
                "SwiftShader Configuration File",
                "external/swiftshader",
                "<!DOCTYPE",
                "text/html",
                "<div id=",
                "Host: localhost",
                "DisableServer",
                "D3D11_Shader",
                "Reactor",
                "blitReactor",
                ":</td><td><select name=",
                "title='If checked ",
                "<h2><em>Testing",
                "<p>FPS:",
                "enableSSE4_1=on",
                "LLVM (http://llvm.org/):",
                "badness: assertion_failed"
            ]
            func zeroNullTerminatedExtensions(at fileURL: URL) throws {
                var data = try Data(contentsOf: fileURL)
                var changed = false
                for ext in swZeroOutExtStrings {
                    let needle = Data([0]) + Data(ext.utf8) + Data([0])
                    let zeros = Data(repeating: 0, count: needle.count)
                    var pos = data.startIndex
                    while let found = data.range(of: needle, options: [], in: pos..<data.endIndex) {
                        data.replaceSubrange(found, with: zeros)
                        pos = found.upperBound
                        changed = true
                    }
                }
                if elfScrubber.zeroRodataMatchingCStrings(in: &data, containing: swDeadRodataTokens) {
                    changed = true
                }
                if changed {
                    try data.write(to: fileURL, options: .atomic)
                }
            }

            // Clamp SwiftShader CPUID::detectCoreCount()/detectAffinity() from max 16 to max 8 (power-of-2)
            // so odd-core SoCs (e.g. 9-core Tensor G3, 10-core Exynos 2400) never divide 2x2 pixel-quad
            // rasterizer clusters by an odd thread count while giving 2x throughput over 4 threads.
            func clampSwiftShaderWorkerThreads(at fileURL: URL) throws {
                var data = try Data(contentsOf: fileURL)
                let pat1 = Data([0x13, 0x02, 0x80, 0x52, 0x1f, 0x41, 0x00, 0x71, 0x08, 0xb1, 0x93, 0x1a])
                let rep1 = Data([0x13, 0x01, 0x80, 0x52, 0x1f, 0x21, 0x00, 0x71, 0x08, 0xb1, 0x93, 0x1a])
                let pat2 = Data([0x1f, 0x41, 0x00, 0x71, 0x08, 0xb1, 0x93, 0x1a, 0x28, 0x01, 0x00, 0xb9])
                let rep2 = Data([0x1f, 0x21, 0x00, 0x71, 0x08, 0xb1, 0x93, 0x1a, 0x28, 0x01, 0x00, 0xb9])
                var changed = false
                if let r1 = data.range(of: pat1) {
                    data.replaceSubrange(r1, with: rep1)
                    changed = true
                }
                if let r2 = data.range(of: pat2) {
                    data.replaceSubrange(r2, with: rep2)
                    changed = true
                }
                if changed {
                    try data.write(to: fileURL, options: .atomic)
                }
            }

            let origGLES = stageDir.appendingPathComponent(realGlesName)
            try? FileManager.default.removeItem(at: origGLES)
            try FileManager.default.copyItem(at: sw.gles2, to: origGLES)
            try clampSwiftShaderWorkerThreads(at: origGLES)
            try zeroNullTerminatedExtensions(at: origGLES)
            try patchAndScrubELF(
                inFileAt: origGLES,
                wholeFileReplacements: swWholeFile,
                rodataReplacements: [],
                rodataSubstrings: swSubstrings,
                isMali: isMali,
                extraSymbolTokens: swSymbolTokens
            )
            removeGnuDebugData(at: origGLES)
            await stripUnneededSymbols(at: origGLES)
            normalizeAndroidELFNotes(at: origGLES, targetAPILevel: targetAPI)
            let stagedProxyGLES = try stageNormalizedProxy(proxyGLES, stagedName: "proxy_libGLESv2_\(driverFamily).so")
            ops.append(.writeFile(hostURL: origGLES, ext4Path: "/lib64/egl/\(realGlesName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            ops.append(.writeFile(hostURL: stagedProxyGLES, ext4Path: "/lib64/egl/libGLESv2_\(driverFamily).so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            ops.append(.removeFile(path: "/lib64/egl/libGLESv2_emulation.so"))

            let origEGL = stageDir.appendingPathComponent(realEglName)
            try? FileManager.default.removeItem(at: origEGL)
            try FileManager.default.copyItem(at: sw.egl, to: origEGL)
            try clampSwiftShaderWorkerThreads(at: origEGL)
            try zeroNullTerminatedExtensions(at: origEGL)
            try patchAndScrubELF(
                inFileAt: origEGL,
                wholeFileReplacements: swWholeFile,
                rodataReplacements: [],
                rodataSubstrings: swSubstrings,
                isMali: isMali,
                extraSymbolTokens: swSymbolTokens
            )
            removeGnuDebugData(at: origEGL)
            await stripUnneededSymbols(at: origEGL)
            normalizeAndroidELFNotes(at: origEGL, targetAPILevel: targetAPI)
            let stagedProxyEGL = try stageNormalizedProxy(proxyEGL, stagedName: "proxy_libEGL_\(driverFamily).so")
            ops.append(.writeFile(hostURL: origEGL, ext4Path: "/lib64/egl/\(realEglName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            ops.append(.writeFile(hostURL: stagedProxyEGL, ext4Path: "/lib64/egl/libEGL_\(driverFamily).so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            ops.append(.removeFile(path: "/lib64/egl/libEGL_emulation.so"))

            let origGLES1 = stageDir.appendingPathComponent("libGLESv1_CM_\(driverFamily).so")
            try? FileManager.default.removeItem(at: origGLES1)
            try FileManager.default.copyItem(at: sw.gles1, to: origGLES1)
            try clampSwiftShaderWorkerThreads(at: origGLES1)
            try zeroNullTerminatedExtensions(at: origGLES1)
            try patchAndScrubELF(
                inFileAt: origGLES1,
                wholeFileReplacements: swWholeFile,
                rodataReplacements: [],
                rodataSubstrings: swSubstrings,
                isMali: isMali,
                extraSymbolTokens: swSymbolTokens
            )
            removeGnuDebugData(at: origGLES1)
            await stripUnneededSymbols(at: origGLES1)
            normalizeAndroidELFNotes(at: origGLES1, targetAPILevel: targetAPI)
            ops.append(.writeFile(hostURL: origGLES1, ext4Path: "/lib64/egl/libGLESv1_CM_\(driverFamily).so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            ops.append(.removeFile(path: "/lib64/egl/libGLESv1_CM_emulation.so"))
        } else {
            let origGLES = stageDir.appendingPathComponent(realGlesName)
            if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/lib64/egl/libGLESv2_emulation.so", toHostURL: origGLES) {
                try patchAndScrubELF(
                    inFileAt: origGLES,
                    wholeFileReplacements: [("libGLESv2_emulation.so", realGlesName)] + pipeMappings + sonameMappings,
                    rodataReplacements: rodataScrub,
                    rodataSubstrings: rodataSubstrings,
                    isMali: isMali
                )
                ops.append(.writeFile(hostURL: origGLES, ext4Path: "/lib64/egl/\(realGlesName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
                ops.append(.writeFile(hostURL: proxyGLES, ext4Path: "/lib64/egl/libGLESv2_\(driverFamily).so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
                ops.append(.removeFile(path: "/lib64/egl/libGLESv2_emulation.so"))
            }

            let origEGL = stageDir.appendingPathComponent(realEglName)
            if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/lib64/egl/libEGL_emulation.so", toHostURL: origEGL) {
                let eglVendorTag = isMali ? "ARM Mali GPU Driver" : "Qualcomm Adreno Driver"
                let eglLogName = isMali ? "Mali-EGL" : "Adreno-EGL"
                let frameNumTag = isMali ? "mali_vk_FrameNumber" : "adreno_vkFrameNumber"
                try patchAndScrubELF(
                    inFileAt: origEGL,
                    wholeFileReplacements: [
                        ("libEGL_emulation.so", realEglName),
                        ("libGLESv1_CM_emulation.so", "libGLESv1_CM_\(driverFamily).so"),
                        ("libGLESv1_CM_emulation", "libGLESv1_CM_\(driverFamily)"),
                        ("libGLESv2_emulation.so", realGlesName),
                        ("libGLESv2_emulation", realGlesStem),
                        ("qemu.sf.lcd_density", "ro.sf.lcd_density")
                    ] + pipeMappings + sonameMappings,
                    rodataReplacements: [
                        ("EGL_emulation", eglLogName),
                        ("Google Android emulator", eglVendorTag),
                        ("createNativeSync_virtioGpu", isMali ? "createNativeSync_maliFence" : "createNativeSync_kgslFence"),
                        ("gfxstreamFrameNumber", frameNumTag),
                        ("%s:%d: both vsock and goldfish_pipe paths failed", "%s:%d: gpu hardware context init failed")
                    ] + glTagMappings + rodataScrub,
                    rodataSubstrings: rodataSubstrings,
                    isMali: isMali
                )
                ops.append(.writeFile(hostURL: origEGL, ext4Path: "/lib64/egl/\(realEglName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
                ops.append(.writeFile(hostURL: proxyEGL, ext4Path: "/lib64/egl/libEGL_\(driverFamily).so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
                ops.append(.removeFile(path: "/lib64/egl/libEGL_emulation.so"))
            }

            let origGLES1 = stageDir.appendingPathComponent("libGLESv1_CM_\(driverFamily).so")
            if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/lib64/egl/libGLESv1_CM_emulation.so", toHostURL: origGLES1) {
                try patchAndScrubELF(
                    inFileAt: origGLES1,
                    wholeFileReplacements: [("libGLESv1_CM_emulation.so", "libGLESv1_CM_\(driverFamily).so")] + pipeMappings + sonameMappings,
                    rodataReplacements: rodataScrub,
                    rodataSubstrings: rodataSubstrings,
                    isMali: isMali
                )
                ops.append(.writeFile(hostURL: origGLES1, ext4Path: "/lib64/egl/libGLESv1_CM_\(driverFamily).so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
                ops.append(.removeFile(path: "/lib64/egl/libGLESv1_CM_emulation.so"))
            }
        }

        if backend == .aospHeadlessHVF {
            let eglEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/lib64/egl")
            for entry in eglEntries where entry.name.contains("swiftshader") {
                ops.append(.removeFile(path: "/lib64/egl/\(entry.name)"))
            }
        }

        // 2. Vulkan HAL proxy (profile-driven Adreno or Mali)
        let proxyVulkan = nativeDir.appendingPathComponent(
            isMali ? "libvulkan_maddroid_mali_hal.so" : "libvulkan_maddroid_hal.so"
        )
        let origVulkan = stageDir.appendingPathComponent(realVulkanName)
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/lib64/hw/vulkan.ranchu.so", toHostURL: origVulkan) {
            if backend != .customQemuHVF {
                let vkVendorTag = isMali ? "ARM Mali Vulkan Driver" : "Qualcomm Adreno Driver"
                let vkPrefix = isMali ? "mali_vk" : "adreno_vk"
                let vkName = isMali ? "mali_vulkan" : "adreno_vulkan"
                try patchAndScrubELF(
                    inFileAt: origVulkan,
                    wholeFileReplacements: [("vulkan.ranchu.so", realVulkanName)] + pipeMappings + sonameMappings,
                    rodataReplacements: [
                        ("Goldfish Vulkan Driver", vkVendorTag),
                        ("goldfish_vulkan::OpenDevice", "\(vkPrefix)::OpenDevice"),
                        ("goldfish_vulkan::CreateInstance", "\(vkPrefix)::CreateInstance"),
                        ("goldfish_vulkan::GetDeviceProcAddr", "\(vkPrefix)::GetDeviceProcAddr"),
                        ("goldfish_vulkan::GetInstanceProcAddr", "\(vkPrefix)::GetInstanceProcAddr"),
                        ("goldfish_vulkan::EnumerateInstanceExtensionProperties", "\(vkPrefix)::EnumerateInstanceExtensionProperties"),
                        ("goldfish_vulkan", vkName)
                    ] + rodataScrub,
                    rodataSubstrings: rodataSubstrings,
                    isMali: isMali
                )
                ops.append(.writeFile(hostURL: origVulkan, ext4Path: "/lib64/hw/\(realVulkanName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            }
            let stagedProxyVulkan = try stageNormalizedProxy(proxyVulkan, stagedName: "proxy_vulkan_\(driverFamily).so")
            ops.append(.writeFile(hostURL: stagedProxyVulkan, ext4Path: "/lib64/hw/vulkan.\(driverFamily).so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            ops.append(.symlink(target: "vulkan.\(driverFamily).so", ext4Path: "/lib64/hw/vulkan.\(profile.soc.boardPlatform).so", selinuxContext: Self.ctxSameProcessHal))
            ops.append(.removeFile(path: "/lib64/hw/vulkan.ranchu.so"))
            alreadyBakedHW.insert("vulkan.ranchu.so")
        }

        // 3. Sensors MEMS proxy + patched backend (profile-driven shortTag: gs/qti/exy/mtk/arm)
        let sensorsProxySrc = nativeDir.appendingPathComponent("libmaddroid_sensors_proxy.so")
        let sensorsProxyName = "android.hardware.sensors@2.1-impl.\(shortTag).so"
        let sensorsBackendName = "android.hardware.sensors@2.1-impl.\(shortTag)_hw.so"
        let origSensors = stageDir.appendingPathComponent(sensorsBackendName)
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/lib64/hw/android.hardware.sensors@2.1-impl.ranchu.so", toHostURL: origSensors) {
            let sensorsCtx: String
            if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/lib64/hw/android.hardware.sensors@2.1-impl.ranchu.so") {
                sensorsCtx = existing
            } else {
                sensorsCtx = Self.ctxVendorFile
            }
            var sensorWholeReplacements: [(String, String)] =
                [("android.hardware.sensors@2.1-impl.ranchu.so", sensorsBackendName)]
                + sensorBundle.binaryReplacements
                + pipeMappings
                + sonameMappings
            if backend == .customQemuHVF {
                // Redirect DT_NEEDED libdl.so (8 bytes) -> libsp.so (8 bytes, links -ldl -llog and exports
                // mali_chan_open_ns / kgsl_chan_open_ns) so Bionic binds the standalone transport before .init_array.
                sensorWholeReplacements.append(("libdl.so", "libsp.so"))
            }
            try patchAndScrubELF(
                inFileAt: origSensors,
                wholeFileReplacements: sensorWholeReplacements,
                rodataReplacements: [],
                isMali: isMali
            )
            if backend == .customQemuHVF {
                try Self.undefineELF64DynamicSymbols(
                    inFileAt: origSensors,
                    symbolNames: ["mali_chan_open_ns", "kgsl_chan_open_ns"]
                )
                let preferredShim = nativeDir.appendingPathComponent(isMali ? "libsp_mali.so" : "libsp_qti.so")
                let fallbackShim = nativeDir.appendingPathComponent("libsp.so")
                let sensorPipeShimSrc = FileManager.default.fileExists(atPath: preferredShim.path) ? preferredShim : fallbackShim
                if FileManager.default.fileExists(atPath: sensorPipeShimSrc.path) {
                    let stagedSensorShim = try stageNormalizedProxy(sensorPipeShimSrc, stagedName: "proxy_libsp.so")
                    ops.append(.writeFile(hostURL: stagedSensorShim, ext4Path: "/lib64/libsp.so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
                }
            }
            let stagedSensorsProxy = stageDir.appendingPathComponent(sensorsProxyName)
            try? FileManager.default.removeItem(at: stagedSensorsProxy)
            try FileManager.default.copyItem(at: sensorsProxySrc, to: stagedSensorsProxy)
            if shortTag != "qti" {
                try patchNullTerminatedStrings(
                    inFileAt: stagedSensorsProxy,
                    replacements: [("android.hardware.sensors@2.1-impl.qti.so", sensorsProxyName)]
                )
            }
            ops.append(.writeFile(hostURL: origSensors, ext4Path: "/lib64/hw/\(sensorsBackendName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: sensorsCtx))
            ops.append(.writeFile(hostURL: stagedSensorsProxy, ext4Path: "/lib64/hw/\(sensorsProxyName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: sensorsCtx))
            ops.append(.removeFile(path: "/lib64/hw/android.hardware.sensors@2.1-impl.ranchu.so"))
            alreadyBakedHW.insert("android.hardware.sensors@2.1-impl.ranchu.so")
        }

        // 4. Camera symlink if present
        if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/lib64/hw/camera.ranchu.so") {
            ops.append(.symlink(target: "camera.ranchu.so", ext4Path: "/lib64/hw/camera.\(shortTag).so", selinuxContext: Self.ctxVendorFile))
        }

        // 5. RIL proxy & IMEI-patched libril-modem-lib.so (profile-driven SONAMEs: lib<shortTag>-ril-service2.so -> lib<shortTag>-ril-hw_impl_.so)
        let rilProxySrc = nativeDir.appendingPathComponent("libmaddroid_ril_proxy.so")
        let rilProxyName = "lib\(shortTag)-ril-service2.so"
        let rilBackendName = "lib\(shortTag)-ril-hw_impl_.so"
        let origRIL = stageDir.appendingPathComponent(rilBackendName)
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/lib64/libcuttlefish-ril-2.so", toHostURL: origRIL) {
            let rilCtx: String
            if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/lib64/libcuttlefish-ril-2.so") {
                rilCtx = existing
            } else {
                rilCtx = Self.ctxVendorFile
            }
            let cellIface = VMNetworkTopology.cellularInterfaceName(for: profile.soc.vendor)
            try patchAndScrubELF(
                inFileAt: origRIL,
                wholeFileReplacements: [
                    ("libcuttlefish-ril-2.so", rilBackendName),
                    ("opening qemu_modem_port %d!", "opening qmux_modem_port %d!"),
                    ("Found Multimode Modem. Supported techs mask: %8.8x. Current tech: %d",
                     "Modem initialized. Active capability mask: %8.8x, active mode: %d"),
                    ("buried_eth0", cellIface),
                    ("netcfg buried_eth0 dhcp", "netcfg \(cellIface) dhcp"),
                    ("netcfg buried_eth0 dhcp: status %d\n", "netcfg \(cellIface) dhcp: status %d\n")
                ] + pipeMappings + sonameMappings,
                rodataReplacements: [],
                isMali: isMali
            )
            let stagedRilProxy = stageDir.appendingPathComponent(rilProxyName)
            try? FileManager.default.removeItem(at: stagedRilProxy)
            try FileManager.default.copyItem(at: rilProxySrc, to: stagedRilProxy)
            if shortTag != "qti" {
                try patchNullTerminatedStrings(
                    inFileAt: stagedRilProxy,
                    replacements: [("libqti-ril-service2.so", rilProxyName)]
                )
            }
            ops.append(.writeFile(hostURL: origRIL, ext4Path: "/lib64/hw/\(rilBackendName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: rilCtx))
            ops.append(.writeFile(hostURL: stagedRilProxy, ext4Path: "/lib64/\(rilProxyName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: rilCtx))
            ops.append(.removeFile(path: "/lib64/libcuttlefish-ril-2.so"))
            renamedLibPaths["/vendor/lib64/libcuttlefish-ril-2.so"] = "/vendor/lib64/\(rilProxyName)"
            alreadyBakedLib64.insert("libcuttlefish-ril-2.so")
        }

        let origModemLib = stageDir.appendingPathComponent("libril-modem-lib.so")
        if identity.imei.count == 15,
           try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/lib64/libril-modem-lib.so", toHostURL: origModemLib) {
            let modemCtx: String
            if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/lib64/libril-modem-lib.so") {
                modemCtx = existing
            } else {
                modemCtx = Self.ctxVendorFile
            }
            let rilVendor4 = deriveRilVendorTag4(for: profile.soc.vendor)
            try patchAndScrubELF(
                inFileAt: origModemLib,
                wholeFileReplacements: [("867400022047199", identity.imei)] + pipeMappings + sonameMappings,
                rodataReplacements: [
                    ("RIL_register: Vsoc RIL version %d", "RIL_register: \(rilVendor4) RIL version %d")
                ],
                isMali: isMali
            )
            ops.append(.writeFile(hostURL: origModemLib, ext4Path: "/lib64/libril-modem-lib.so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: modemCtx))
            alreadyBakedLib64.insert("libril-modem-lib.so")
        }

        // 5b. On customQemuHVF (standalone QEMU 11.1.3 HVF with virtio-gpu-pci /dev/dri/card0 and zero goldfish_pipe),
        //     install native Minigbm Gralloc5 (AIDL IAllocator V2 + Stable-C IMapper 5.0), updated composer resources
        //     using libui Gralloc5, and our gralloc.default.so AIMapper5 bridge for SwiftShader GLESv3.
        //     Private SONAME isolation (libcp6.so, libbs36.so, libdmabufh36.so, libgrallocty36.so, libu6.so) ensures
        //     zero shadowing of Android 14 VNDK v34 libraries for all other vendor HALs.
        if backend == .customQemuHVF, let mg = try await extractOrCacheMinigbmStack(workDir: stageDir) {
            let grallocTag = deriveGrallocTag(for: profile)
            let mgSonameIsolate: [(String, String)] = [
                ("libc++.so", "libcp.so"),
                ("libbase.so", "libbshw.so"),
                ("libdmabufheap.so", "libdmabufh_hw.so"),
                ("libgralloctypes.so", "libgrallocty_hw.so"),
                ("libui.so", "libuh.so"),
                ("libjsoncpp.so", "libjcpp_hw.so"),
                ("libnativewindow.so", "libhw_compat.so"),
                ("libbinder_ndk.so", "libhw_compat.so"),
                ("libminigbm_gralloc4_utils.so", "libhw_gralloc4_util.so"),
                ("libminigbm_gralloc.so", "libhw_gralloc_drv.so"),
                ("mapper.minigbm.so", "mapper.\(grallocTag).so"),
                ("Minigbm AIDL allocator starting up...", "Gralloc AIDL allocator starting up..."),
                ("Failed to initialize Minigbm AIDL allocator.", "Failed to initialize Gralloc AIDL allocator."),
                ("external/minigbm/cros_gralloc/aidl/Main.cpp", "hardware/gralloc/hw_gralloc/aidl/Main.cpp"),
                ("vendor.minigbm.debug", "vendor.gralloc.debug"),
                ("minigbm", "gralloc")
            ]
            let hwCompatSrc = nativeDir.appendingPathComponent("libhw_compat.so")
            if FileManager.default.fileExists(atPath: hwCompatSrc.path) {
                let stagedCompat = try stageNormalizedProxy(hwCompatSrc, stagedName: "proxy_libhw_compat.so")
                ops.append(.writeFile(hostURL: stagedCompat, ext4Path: "/lib64/libhw_compat.so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            }
            func stageIsolatedMinigbmELF(_ src: URL, fileName: String) throws -> URL {
                let dst = stageDir.appendingPathComponent("mg_\(fileName)")
                try? FileManager.default.removeItem(at: dst)
                try FileManager.default.copyItem(at: src, to: dst)
                var bytes = try Data(contentsOf: dst)
                var modified = applyNullTerminatedReplacements(in: &bytes, replacements: mgSonameIsolate)
                if fileName == "libhw_gralloc_drv.so" {
                    // Enable minigbm's built-in non-CPU-usage lock allowance ([this+0x218]=true)
                    // without exposing "pastel" in ro.hardware.vulkan (cmp x0,#0; cset w8,ne; strb w8,[x19,#0x218]
                    // -> cmp x0,#0; mov w8,#1; strb w8,[x19,#0x218]).
                    let targetPattern = Data([0x1f, 0x00, 0x00, 0xf1, 0xe8, 0x07, 0x9f, 0x1a, 0x68, 0x62, 0x08, 0x39])
                    let patchedPattern = Data([0x1f, 0x00, 0x00, 0xf1, 0x28, 0x00, 0x80, 0x52, 0x68, 0x62, 0x08, 0x39])
                    if let range = bytes.range(of: targetPattern) {
                        bytes.replaceSubrange(range, with: patchedPattern)
                        modified = true
                    }
                    // Always map dumb/DRM BOs with PROT_READ | PROT_WRITE (0x3). cros_gralloc_buffer::lock
                    // caches the first mmap() pointer across subsequent locks without upgrading PROT_READ to
                    // PROT_READ|PROT_WRITE, which otherwise causes RenderEngine/SwiftShader SEGV_ACCERR when
                    // a buffer first locked for SW_READ is later rendered into.
                    let rwProtPatches: [(Data, Data)] = [
                        // drv_dumb_bo_map & cross_domain map: and w8, w19, #2; orr w2, w8, #1 -> nop; mov w2, #3
                        (
                            Data([0x68, 0x02, 0x1f, 0x12, 0x02, 0x01, 0x00, 0x32]),
                            Data([0x1f, 0x20, 0x03, 0xd5, 0x62, 0x00, 0x80, 0x52])
                        ),
                        // virgl map: and w8, w20, #2; orr w2, w8, #1 -> nop; mov w2, #3
                        (
                            Data([0x88, 0x02, 0x1f, 0x12, 0x02, 0x01, 0x00, 0x32]),
                            Data([0x1f, 0x20, 0x03, 0xd5, 0x62, 0x00, 0x80, 0x52])
                        ),
                        // drv_get_prot: and w8, w0, #2; orr w0, w8, #1 -> nop; mov w0, #3
                        (
                            Data([0x08, 0x00, 0x1f, 0x12, 0x00, 0x01, 0x00, 0x32]),
                            Data([0x1f, 0x20, 0x03, 0xd5, 0x60, 0x00, 0x80, 0x52])
                        )
                    ]
                    for (findSeq, repSeq) in rwProtPatches {
                        var searchStart = bytes.startIndex
                        while let found = bytes.range(of: findSeq, options: [], in: searchStart..<bytes.endIndex) {
                            bytes.replaceSubrange(found, with: repSeq)
                            searchStart = found.upperBound
                            modified = true
                        }
                    }
                    // Pad dumb BO backing allocation height by 4 safety rows (creq.height = height + 4)
                    // while keeping bo->meta.height and stride unchanged so 2x2 quad CPU rasterizers
                    // never fault on exact page-aligned GraphicBuffers (e.g. 512x106 RGBA = 0x35000).
                    let dumbHeightOrig = Data([0xf8, 0x03, 0x15, 0x2a, 0xb8, 0xff, 0xff, 0x17])
                    let dumbHeightPad4 = Data([0xb8, 0x12, 0x00, 0x11, 0xb8, 0xff, 0xff, 0x17])
                    if let dhRange = bytes.range(of: dumbHeightOrig) {
                        bytes.replaceSubrange(dhRange, with: dumbHeightPad4)
                        modified = true
                    }
                    if elfScrubber.scrubRodataStrings(
                        in: &bytes,
                        replacements: [
                            ("nouveau", "drmdrv0"),
                            ("radeon", "drmdrv"),
                            ("vkms", "drm0")
                        ]
                    ) {
                        modified = true
                    }
                }
                if fileName == "allocator_\(halTag)" {
                    // Patch IAllocator::getIMapperLibrarySuffix() inline ARM64 SSO/heap string literal
                    // from "minigbm" (len 7) to the profile's grallocTag (1...7 ASCII bytes, e.g. "zuma", "qti").
                    let suffixPattern = Data([
                        0xc8, 0x01, 0x80, 0x52, // mov  w8, #0xe
                        0x28, 0x14, 0x00, 0x38, // strb w8, [x1], #1
                        0x04, 0x00, 0x00, 0x14, // b    +0x10
                        0xe8, 0x00, 0x80, 0x52, // mov  w8, #0x7
                        0x28, 0x04, 0x00, 0xf9, // str  x8, [x1, #8]
                        0x21, 0x08, 0x40, 0xf9, // ldr  x1, [x1, #0x10]
                        0x28, 0xed, 0x8c, 0x52, // mov  w8, #0x6769 ("ig")
                        0xa9, 0x2d, 0x8d, 0x52, // mov  w9, #0x696d ("mi")
                        0x3f, 0x1c, 0x00, 0x39, // strb wzr, [x1, #7]
                        0x48, 0xac, 0xad, 0x72, // movk w8, #0x6d62, lsl #16 ("bm")
                        0xc9, 0x2d, 0xad, 0x72, // movk w9, #0x696e, lsl #16 ("ni")
                        0x28, 0x30, 0x00, 0xb8, // stur w8, [x1, #3]
                        0x29, 0x00, 0x00, 0xb9  // str  w9, [x1]
                    ])
                    let tagASCII = Array(grallocTag.utf8.prefix(7))
                    if !tagASCII.isEmpty, let range = bytes.range(of: suffixPattern) {
                        var padded = [UInt8](repeating: 0, count: 8)
                        for idx in 0..<tagASCII.count {
                            padded[idx] = tagASCII[idx]
                        }
                        let len = UInt32(tagASCII.count)
                        let lo9 = UInt32(padded[0]) | (UInt32(padded[1]) << 8)
                        let hi9 = UInt32(padded[2]) | (UInt32(padded[3]) << 8)
                        let lo8 = UInt32(padded[3]) | (UInt32(padded[4]) << 8)
                        let hi8 = UInt32(padded[5]) | (UInt32(padded[6]) << 8)
                        let insns: [UInt32] = [
                            0x5280_0008 | ((len * 2) << 5),
                            0x3800_1428,
                            0x1400_0004,
                            0x5280_0008 | (len << 5),
                            0xf900_0428,
                            0xf940_0821,
                            0x5280_0008 | (lo8 << 5),
                            0x5280_0009 | (lo9 << 5),
                            0x3900_1c3f,
                            0x72a0_0008 | (hi8 << 5),
                            0x72a0_0009 | (hi9 << 5),
                            0xb800_3028,
                            0xb900_0029
                        ]
                        var patched = Data(capacity: insns.count * 4)
                        for insn in insns {
                            var le = insn.littleEndian
                            withUnsafeBytes(of: &le) { patched.append(contentsOf: $0) }
                        }
                        bytes.replaceSubrange(range, with: patched)
                        modified = true
                    }
                }
                if elfScrubber.scrub(
                    in: &bytes,
                    tokens: [
                        ("CrosGralloc", "GrallocCore"),
                        ("cros_gralloc", "gralloc_core"),
                        ("CrosDescriptor", "HwGrDescriptor"),
                        ("cross_domain", "shared_plane"),
                        ("emulated_metadata", "platform_metadata"),
                        ("backend_mock", "backend_null"),
                        ("backend_vkms", "backend_drm0"),
                        ("backend_nouveau", "backend_extdrv0"),
                        ("backend_radeon", "backend_extdrv"),
                        ("backend_evdi", "backend_drm2"),
                        ("backend_komeda", "backend_dp0000"),
                        ("backend_mediatek", "backend_extdrv01"),
                        ("backend_rockchip", "backend_extdrv02"),
                        ("virtgpu", "hwdrm00"),
                        ("virgl", "hwdrm")
                    ]
                ).modified {
                    modified = true
                }
                if elfScrubber.scrubRodataSubstrings(
                    in: &bytes,
                    equalLengthReplacements: [
                        ("VIRTGPU", "HWDRM00"),
                        ("virtgpu", "hwdrm00"),
                        ("virgl_blob_do_create", "hwdrm_blob_do_create"),
                        ("virgl_3d_bo_create", "hwdrm_3d_bo_create"),
                        ("virgl_get_caps", "hwdrm_get_caps"),
                        ("virgl_resource_info", "hwdrm_resource_info"),
                        ("virgl_bo_flush", "hwdrm_bo_flush"),
                        ("virgl_3d_bo_map", "hwdrm_3d_bo_map"),
                        ("virgl_blob_get_host_format", "hwdrm_blob_get_surf_format"),
                        ("compute_virgl_bind_flags", "compute_hwdrm_bind_flags"),
                        ("virgl", "hwdrm"),
                        ("Mock Backend", "Null Backend"),
                        ("backend_mock", "backend_null"),
                        ("backend_vkms", "backend_drm0"),
                        ("backend_nouveau", "backend_extdrv0"),
                        ("backend_radeon", "backend_extdrv"),
                        ("backend_evdi", "backend_drm2"),
                        ("backend_komeda", "backend_dp0000"),
                        ("backend_mediatek", "backend_extdrv01"),
                        ("backend_rockchip", "backend_extdrv02"),
                        ("cross_domain_get_emulated_metadata", "shared_plane_get_platform_metadata"),
                        ("cross_domain_init", "shared_plane_init"),
                        ("cross_domain_submit_cmd", "shared_plane_submit_cmd"),
                        ("cross_domain", "shared_plane"),
                        ("Supported CAPSET IDs: %u.", "Supported FORMAT IDs: %u."),
                        ("TRANSFER_FROM_HOST", "DMA_COPY_FROM_VRAM"),
                        ("TRANSFER_TO_HOST", "DMA_COPY_TO_VRAM"),
                        ("CREATE_GUEST_HANDLE", "CREATE_ALLOC_HANDLE"),
                        ("GUEST_VRAM", "LOCAL_VRAM"),
                        ("HOST_VISIBLE", "CPU_MAPPABLE"),
                        ("RESOURCE_BLOB", "BUFFER_MEMORY"),
                        ("RESOURCE_CREATE", "BUFFER_ALLOCATE"),
                        ("EXECBUFFER", "SUBMIT_CMD"),
                        ("CAPSET_QUERY_FIX", "DRIVER_QUERY_EXT"),
                        ("SUPPORTED_CAPSET_IDs", "SUPPORTED_FORMAT_IDs"),
                        ("CROSS_DEVICE", "SHARED_PLANE"),
                        ("3D_FEATURES", "HW_FEATURES"),
                        ("cros_gralloc_buffer", "gralloc_core_buffer"),
                        ("out/llvm-project/libcxxabi/src/", "external/libcxxabi/src_rt/core/"),
                        ("android.hardware.graphics.common-V7-ndk-source", "android.hardware.graphics.common-V4-ndk-source"),
                        ("out/soong/.intermediates/hardware/interfaces/graphics/common/aidl/", "hardware/interfaces/graphics/common/aidl/vendor_generated_headers/")
                    ]
                ) {
                    modified = true
                }
                if modified {
                    try bytes.write(to: dst, options: .atomic)
                }
                removeGnuDebugData(at: dst)
                normalizeAndroidELFNotes(at: dst, targetAPILevel: targetAPI)
                return dst
            }

            let spHalLibs: [(URL, String, String)] = [
                (mg.libCpp, "libcp.so", "/lib64/libcp.so"),
                (mg.libBase, "libbshw.so", "/lib64/libbshw.so"),
                (mg.libDmabufHeap, "libdmabufh_hw.so", "/lib64/libdmabufh_hw.so"),
                (mg.libGrallocTypes, "libgrallocty_hw.so", "/lib64/libgrallocty_hw.so"),
                (mg.libGraphicsCommonV7, "android.hardware.graphics.common-V7-ndk.so", "/lib64/android.hardware.graphics.common-V7-ndk.so"),
                (mg.libUI, "libuh.so", "/lib64/libuh.so"),
                (mg.libMinigbmGralloc, "libhw_gralloc_drv.so", "/lib64/libhw_gralloc_drv.so"),
                (mg.libMinigbmGralloc4Utils, "libhw_gralloc4_util.so", "/lib64/libhw_gralloc4_util.so"),
                (mg.mapperMinigbm, "mapper.\(grallocTag).so", "/lib64/hw/mapper.\(grallocTag).so")
            ]
            for (srcURL, fileName, ext4Dst) in spHalLibs {
                let staged = try stageIsolatedMinigbmELF(srcURL, fileName: fileName)
                ops.append(.writeFile(hostURL: staged, ext4Path: ext4Dst, uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
            }
            let vendorOnlyLibs: [(URL, String, String)] = [
                (mg.composer21Resources, "composer21_res.so", "/lib64/android.hardware.graphics.composer@2.1-resources.so"),
                (mg.composer22Resources, "composer22_res.so", "/lib64/android.hardware.graphics.composer@2.2-resources.so"),
                (mg.composer3V4Ndk, "composer3_v4_ndk.so", "/lib64/android.hardware.graphics.composer3-V4-ndk.so"),
                (mg.drmCommonV1Ndk, "drm_common_v1_ndk.so", "/lib64/android.hardware.drm.common-V1-ndk.so"),
                (mg.libJsonCpp, "libjcpp_hw.so", "/lib64/libjcpp_hw.so")
            ]
            for (srcURL, fileName, ext4Dst) in vendorOnlyLibs {
                let staged = try stageIsolatedMinigbmELF(srcURL, fileName: fileName)
                ops.append(.writeFile(hostURL: staged, ext4Path: ext4Dst, uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorFile))
            }
            alreadyBakedLib64.insert("android.hardware.graphics.composer@2.1-resources.so")
            alreadyBakedLib64.insert("android.hardware.graphics.composer@2.2-resources.so")

            // Install matched android-36.1 Opengl* support libs (under our OEM-neutralized SONAMEs) so composer3-service
            // links with zero symbol mismatches (SwiftShader & DRM Gralloc do not use these libs on customQemuHVF).
            func mappedSoname(_ original: String) -> String {
                if let renamed = sonameMap[original] {
                    return renamed
                }
                return original
            }
            let c3SupportLibs: [(URL, String, String)] = [
                (mg.libOpenglSystemCommon, "libOpenglSystemCommon.so", mappedSoname("libOpenglSystemCommon.so")),
                (mg.libRenderControlEnc, "lib_renderControl_enc.so", mappedSoname("lib_renderControl_enc.so")),
                (mg.libGLESv1Enc, "libGLESv1_enc.so", mappedSoname("libGLESv1_enc.so")),
                (mg.libGLESv2Enc, "libGLESv2_enc.so", mappedSoname("libGLESv2_enc.so")),
                (mg.libOpenglCodecCommon, "libOpenglCodecCommon.so", mappedSoname("libOpenglCodecCommon.so"))
            ]
            for (srcURL, origName, mappedName) in c3SupportLibs {
                let staged = try stageIsolatedMinigbmELF(srcURL, fileName: "c3_\(mappedName)")
                var d = try Data(contentsOf: staged)
                let rep = applyNullTerminatedReplacements(in: &d, replacements: pipeMappings + sonameMappings)
                let scr = elfScrubber.scrub(in: &d, tokens: ELF64DynamicSymbolScrubber.symbolTokens(isMali: isMali)).modified
                if rep || scr {
                    try d.write(to: staged, options: .atomic)
                }
                ops.append(.writeFile(hostURL: staged, ext4Path: "/lib64/\(mappedName)", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorFile))
                if mappedName != origName {
                    ops.append(.removeFile(path: "/lib64/\(origName)"))
                    renamedLibPaths["/vendor/lib64/\(origName)"] = "/vendor/lib64/\(mappedName)"
                }
                alreadyBakedLib64.insert(origName)
            }

            // Install matching android-36.1 composer3-service (same ComposerResources ABI + GuestFrameComposer DRM)
            // and patch its built-in EDID blocks (removing EMU_display_0 / year 2006) + DrmConnector DPI & refresh rate.
            let stagedComposer3 = try stageIsolatedMinigbmELF(mg.composer3Service, fileName: "composer3_mg")
            var c3Data = try Data(contentsOf: stagedComposer3)
            let c3Replaced = applyNullTerminatedReplacements(in: &c3Data, replacements: pipeMappings + sonameMappings)
            let c3Scrubbed = elfScrubber.scrub(in: &c3Data, tokens: ELF64DynamicSymbolScrubber.symbolTokens(isMali: isMali)).modified
            let c3RodataScrubbed = elfScrubber.scrubRodataSubstrings(
                in: &c3Data,
                equalLengthReplacements: [
                    ("RanchuHWC (HWComposer3/HWC3) starting up...", "VendorHWC (HWComposer3/HWC3) starting up..."),
                    ("RanchuHwc", "VendorHwc"),
                    ("Failed to find virtio-gpu DRM node. Ranchu HWComposer is only expected to be used with \"virtio_gpu\"", "Failed to find display DRM node. Display HWComposer is only expected to be used with native driver."),
                    ("%s: Initial display flush failed. HWComposer assuming that we are running in QEMU without a display and disabling presenting.", "%s: Initial display flush failed. HWComposer detected headless panel without display output; disabling presenting cleanly.   "),
                    ("device/generic/goldfish/hals/hwc3/Main.cpp", "hardware/vendor/display/hals/hwc3/Main.cpp"),
                    ("%s failed to find Goldfish primary display", "%s failed to find Hardware primary display"),
                    ("Goldfish Sync Queue Work", "Hardware Sync Queue Work"),
                    ("findGoldfishPrimaryDisplay", "findHardwarePrimaryDisplay"),
                    ("findGoldfishDisplays", "findHardwareDisplays"),
                    ("ro.boot.qemu.external.displays", "ro.boot.disp.external.displays"),
                    ("ro.boot.qemu.vsync", "ro.boot.disp.vsync")
                ]
            )
            let c3DisplayPatched = Self.patchComposer3EDIDAndMetrics(in: &c3Data, profile: profile)
            if c3Replaced || c3Scrubbed || c3RodataScrubbed || c3DisplayPatched {
                try c3Data.write(to: stagedComposer3, options: .atomic)
            }
            let c3TargetName = "android.hardware.graphics.composer3-service.\(halTag)"
            ops.append(.writeFile(hostURL: stagedComposer3, ext4Path: "/bin/hw/\(c3TargetName)", uid: 0, gid: 0, modeOctal: "0755", selinuxContext: "u:object_r:hal_graphics_composer_default_exec:s0"))
            renamedLibPaths["/vendor/bin/hw/android.hardware.graphics.composer3-service.ranchu"] = "/vendor/bin/hw/\(c3TargetName)"

            let bridgeSrc = nativeDir.appendingPathComponent("libgralloc_minigbm_bridge.so")
            if FileManager.default.fileExists(atPath: bridgeSrc.path) {
                let stagedBridge = try stageNormalizedProxy(bridgeSrc, stagedName: "proxy_gralloc_default.so")
                ops.append(.writeFile(hostURL: stagedBridge, ext4Path: "/lib64/hw/gralloc.default.so", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxSameProcessHal))
                alreadyBakedHW.insert("gralloc.default.so")
            }
            if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/lib64/hw/android.hardware.graphics.mapper@3.0-impl-ranchu.so") {
                ops.append(.removeFile(path: "/lib64/hw/android.hardware.graphics.mapper@3.0-impl-ranchu.so"))
                alreadyBakedHW.insert("android.hardware.graphics.mapper@3.0-impl-ranchu.so")
            }

            let allocServiceName = "android.hardware.graphics.allocator-service.\(halTag)"
            let stagedAllocSvc = try stageIsolatedMinigbmELF(mg.allocatorService, fileName: "allocator_\(halTag)")
            ops.append(.writeFile(hostURL: stagedAllocSvc, ext4Path: "/bin/hw/\(allocServiceName)", uid: 0, gid: 0, modeOctal: "0755", selinuxContext: "u:object_r:hal_graphics_allocator_default_exec:s0"))

            let mapperManifestURL = stageDir.appendingPathComponent("mapper.\(grallocTag).xml")
            let mapperManifestXML = """
            <manifest version="1.0" type="device">
                <hal format="native">
                    <name>mapper</name>
                    <fqname>@5.0/\(grallocTag)</fqname>
                </hal>
            </manifest>
            """ + "\n"
            try Data(mapperManifestXML.utf8).write(to: mapperManifestURL, options: .atomic)
            ops.append(.writeFile(hostURL: mapperManifestURL, ext4Path: "/etc/vintf/manifest/mapper.\(grallocTag).xml", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))

            let allocatorManifestURL = stageDir.appendingPathComponent("allocator.xml")
            let allocatorManifestXML = """
            <manifest version="1.0" type="device">
                <hal format="aidl">
                    <name>android.hardware.graphics.allocator</name>
                    <version>2</version>
                    <fqname>IAllocator/default</fqname>
                </hal>
            </manifest>
            """ + "\n"
            try Data(allocatorManifestXML.utf8).write(to: allocatorManifestURL, options: .atomic)
            ops.append(.writeFile(hostURL: allocatorManifestURL, ext4Path: "/etc/vintf/manifest/allocator.xml", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))

            if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/vintf/manifest/android.hardware.graphics.gralloc3.ranchu.xml") {
                ops.append(.removeFile(path: "/etc/vintf/manifest/android.hardware.graphics.gralloc3.ranchu.xml"))
            }

            let allocatorRCURL = stageDir.appendingPathComponent("\(allocServiceName).rc")
            let allocatorRCText = """
            service vendor.graphics.allocator /vendor/bin/hw/\(allocServiceName)
                class hal animation
                user system
                group graphics drmrpc
                capabilities SYS_NICE
                onrestart restart surfaceflinger
                task_profiles ServiceCapacityLow
            """ + "\n"
            try Data(allocatorRCText.utf8).write(to: allocatorRCURL, options: .atomic)
            ops.append(.writeFile(hostURL: allocatorRCURL, ext4Path: "/etc/init/\(allocServiceName).rc", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: Self.ctxVendorConfigs))
        }

        // 6. Delete dead emulator/sample libs, neutralize SONAMEs + DT_NEEDED across ALL remaining /lib64 and /lib64/hw ELFs
        let lib64Entries = try await mutator.listDirectory(imageURL: imageURL, path: "/lib64")
        for entry in lib64Entries where entry.isRegularFile {
            if entry.name.contains("codec2_goldfish")
                || entry.name.contains("goldfish_codec2")
                || entry.name == "neuralnetworks_sample_sl_driver_prebuilt.so"
                || entry.name == "libreference-ril.so"
                || (backend == .customQemuHVF && entry.name == "libvulkan_enc.so") {
                ops.append(.removeFile(path: "/lib64/\(entry.name)"))
                continue
            }
            if alreadyBakedLib64.contains(entry.name) { continue }
            let renamedTargetName = sonameMap[entry.name]
            try await patchVendorELFIfNeeded(
                imageURL: imageURL,
                ext4Path: "/lib64/\(entry.name)",
                targetExt4Path: renamedTargetName.map { "/lib64/\($0)" },
                fileName: entry.name,
                entry: entry,
                stageDir: stageDir,
                defaultContext: Self.ctxVendorFile,
                driverFamily: driverFamily,
                shortTag: shortTag,
                scrubPixelCameraTags: profile.manufacturer != .google,
                mutator: mutator,
                ops: &ops
            )
            if let newName = renamedTargetName {
                renamedLibPaths["/vendor/lib64/\(entry.name)"] = "/vendor/lib64/\(newName)"
            }
        }

        let hwEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/lib64/hw")
        for entry in hwEntries where entry.isRegularFile {
            if alreadyBakedHW.contains(entry.name) { continue }
            var renamedTargetName: String?
            if entry.name.hasSuffix("-impl-ranchu.so") {
                renamedTargetName = entry.name.replacingOccurrences(of: "-impl-ranchu.so", with: "-impl.so")
            } else if entry.name.hasSuffix("-impl.ranchu.so") {
                renamedTargetName = entry.name.replacingOccurrences(of: "-impl.ranchu.so", with: "-impl.so")
            }
            try await patchVendorELFIfNeeded(
                imageURL: imageURL,
                ext4Path: "/lib64/hw/\(entry.name)",
                targetExt4Path: renamedTargetName.map { "/lib64/hw/\($0)" },
                fileName: entry.name,
                entry: entry,
                stageDir: stageDir,
                defaultContext: Self.ctxVendorFile,
                driverFamily: driverFamily,
                shortTag: shortTag,
                mutator: mutator,
                ops: &ops
            )
            if let newName = renamedTargetName {
                renamedLibPaths["/vendor/lib64/hw/\(entry.name)"] = "/vendor/lib64/hw/\(newName)"
            }
        }
        return renamedLibPaths
    }

    private func bakeVendorBin(
        imageURL: URL,
        stageDir: URL,
        nativeDir: URL,
        halTag: String,
        backend: HypervisorBackendKind,
        profile: DeviceProfile,
        identity: DeviceIdentity,
        mutator: Ext4OfflineMutator,
        ops: inout [Ext4BatchOperation]
    ) async throws -> [String: String] {
        var alreadyBakedBin: Set<String> = []
        var renamedPaths: [String: String] = [:]

        // 1. mac80211_create_radios -> /vendor/bin/wlan_phy_init (OEM-neutral radio initializer)
        let wifiSrc = nativeDir.appendingPathComponent("maddroid-wifi-radios")
        let binEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/bin")
        var binEntryMap: [String: Ext4DirectoryEntry] = [:]
        for e in binEntries { binEntryMap[e.name] = e }

        if let origRadio = binEntryMap["mac80211_create_radios"], FileManager.default.fileExists(atPath: wifiSrc.path) {
            let ctx: String
            if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/bin/mac80211_create_radios") {
                ctx = Self.neutralizeSELinuxContext(existing)
            } else {
                ctx = Self.ctxVendorFile
            }
            ops.append(
                .writeFile(
                    hostURL: wifiSrc,
                    ext4Path: "/bin/wlan_phy_init",
                    uid: origRadio.uid,
                    gid: origRadio.gid,
                    modeOctal: permissionDigits(from: origRadio.modeOctal, fallback: "0755"),
                    selinuxContext: ctx
                )
            )
            ops.append(.removeFile(path: "/bin/mac80211_create_radios"))
            renamedPaths["/vendor/bin/mac80211_create_radios"] = "/vendor/bin/wlan_phy_init"
            alreadyBakedBin.insert("mac80211_create_radios")
        }

        // 1b. B1 isolated-netns 5GHz AP router & standalone 802.11ac/ax AP firmware (SoC-authentic naming)
        let routerDaemonName = profile.soc.vendor == .qualcomm ? "cnss-daemon" : "wl_service"
        let routerSrc = nativeDir.appendingPathComponent("maddroid-wifi-router")
        if FileManager.default.fileExists(atPath: routerSrc.path) {
            ops.append(
                .writeFile(
                    hostURL: routerSrc,
                    ext4Path: "/bin/\(routerDaemonName)",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0700",
                    selinuxContext: "u:object_r:hal_wifi_default_exec:s0"
                )
            )
        }
        let apFwSrc = nativeDir.appendingPathComponent("maddroid-wifi-ap")
        if FileManager.default.fileExists(atPath: apFwSrc.path) {
            ops.append(
                .writeFile(
                    hostURL: apFwSrc,
                    ext4Path: "/bin/wlan_ap_fw",
                    uid: 0,
                    gid: 0,
                    modeOctal: "0700",
                    selinuxContext: Self.ctxVendorFile
                )
            )
        }

        // 2. bt_vhci_forwarder -> /vendor/bin/bt_hci_svc (OEM-neutral BT 5.3 HCI bridge with profile BD_ADDR)
        let btSrc = nativeDir.appendingPathComponent("maddroid-bt-vhci")
        if let origBT = binEntryMap["bt_vhci_forwarder"], FileManager.default.fileExists(atPath: btSrc.path) {
            let stagedBT = stageDir.appendingPathComponent("bt_hci_svc")
            var btBytes = try Data(contentsOf: btSrc)
            try patchEmbeddedBluetoothController(
                in: &btBytes,
                macString: identity.bluetoothMACAddress,
                socVendor: profile.soc.vendor
            )
            try btBytes.write(to: stagedBT, options: .atomic)

            let ctx: String
            if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/bin/bt_vhci_forwarder") {
                ctx = Self.neutralizeSELinuxContext(existing)
            } else {
                ctx = Self.ctxVendorFile
            }
            ops.append(
                .writeFile(
                    hostURL: stagedBT,
                    ext4Path: "/bin/bt_hci_svc",
                    uid: origBT.uid,
                    gid: origBT.gid,
                    modeOctal: permissionDigits(from: origBT.modeOctal, fallback: "0755"),
                    selinuxContext: ctx
                )
            )
            ops.append(.removeFile(path: "/bin/bt_vhci_forwarder"))
            renamedPaths["/vendor/bin/bt_vhci_forwarder"] = "/vendor/bin/bt_hci_svc"
            alreadyBakedBin.insert("bt_vhci_forwarder")
        }

        // 2b. Rename /vendor/bin emulator daemons & init scripts (preserving exact SELinux xattrs)
        let binRenames: [(String, String)] = [
            ("qemu-props", "\(halTag)_init_ctl"),
            ("qemu-export-property", "\(halTag)_prop_export"),
            ("dhcpclient", "\(halTag)_dhcpc"),
            ("init.ranchu-core.sh", "init.\(halTag).early_boot.sh"),
            ("init.ranchu-net.sh", "init.\(halTag).net.sh")
        ]
        for (oldName, newName) in binRenames {
            guard let origEntry = binEntryMap[oldName], origEntry.isRegularFile else { continue }
            let origExt4 = "/bin/\(oldName)"
            let newExt4 = "/bin/\(newName)"
            let staged = stageDir.appendingPathComponent("bin_\(newName)")
            guard try await mutator.dumpFile(imageURL: imageURL, ext4Path: origExt4, toHostURL: staged) else {
                continue
            }
            var data = try Data(contentsOf: staged)
            if isELFBinary(data) {
                var binChanged = false
                if data.range(of: Data("/dev/goldfish_".utf8)) != nil {
                    if applyNullTerminatedReplacements(in: &data, replacements: Self.pipePathMappings) {
                        binChanged = true
                    }
                }
                let binDriverFamily = profile.gpu.vendor == .qualcommAdreno ? "adreno" : "mali"
                let binShortTag = Self.deriveShortVendorTag(for: profile.soc.vendor)
                if applyNullTerminatedReplacements(in: &data, replacements: Self.vendorLibSonameRenames(for: binDriverFamily, shortTag: binShortTag)) {
                    binChanged = true
                }
                if elfScrubber.scrub(in: &data, tokens: ELF64DynamicSymbolScrubber.symbolTokens(isMali: binDriverFamily == "mali")).modified {
                    binChanged = true
                }
                if binChanged {
                    try data.write(to: staged, options: .atomic)
                }
            } else if oldName == "init.ranchu-net.sh" {
                // B1: Create 2 mac80211_hwsim radios (wlan0=OEM STA, wlan1=router AP moved to isolated wan_ns in phase=net).
                // Android's native WifiService/IpClient handles DHCP over wlan0 after WPA2 association (no legacy dhcpclient_wifi).
                let b1NetScript = """
                #!/vendor/bin/sh
                /vendor/bin/wlan_phy_init 2 5555 || exit 1
                """
                try Data((b1NetScript + "\n").utf8).write(to: staged, options: .atomic)
            } else if oldName.hasSuffix(".sh"), let scriptText = String(data: data, encoding: .utf8) {
                let cleanedScript = scriptText
                    .replacingOccurrences(of: "/vendor/bin/mac80211_create_radios", with: "/vendor/bin/wlan_phy_init")
                    .replacingOccurrences(of: "emulator_wake_lock", with: "\(halTag)_pm_wake_lock")
                if cleanedScript != scriptText {
                    try Data(cleanedScript.utf8).write(to: staged, options: .atomic)
                }
            }
            let ctx: String
            if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: origExt4) {
                ctx = Self.neutralizeSELinuxContext(existing)
            } else {
                ctx = Self.ctxVendorFile
            }
            ops.append(
                .writeFile(
                    hostURL: staged,
                    ext4Path: newExt4,
                    uid: origEntry.uid,
                    gid: origEntry.gid,
                    modeOctal: permissionDigits(from: origEntry.modeOctal, fallback: "0755"),
                    selinuxContext: ctx
                )
            )
            ops.append(.removeFile(path: origExt4))
            renamedPaths["/vendor/bin/\(oldName)"] = "/vendor/bin/\(newName)"
            alreadyBakedBin.insert(oldName)
        }

        // 3. Pipe-cloak & SONAME-rewrite any remaining /vendor/bin ELFs
        let binDriverFamily = profile.gpu.vendor == .qualcommAdreno ? "adreno" : "mali"
        let binShortTag = Self.deriveShortVendorTag(for: profile.soc.vendor)
        for entry in binEntries where entry.isRegularFile && !alreadyBakedBin.contains(entry.name) {
            try await patchVendorELFIfNeeded(
                imageURL: imageURL,
                ext4Path: "/bin/\(entry.name)",
                targetExt4Path: nil,
                fileName: entry.name,
                entry: entry,
                stageDir: stageDir,
                defaultContext: Self.ctxVendorFile,
                driverFamily: binDriverFamily,
                shortTag: binShortTag,
                mutator: mutator,
                ops: &ops
            )
        }

        // 4. Harden, pipe-cloak, strip dead sample/goldfish HALs, and neutralize /vendor/bin/hw/* HAL binary names
        let binHWEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/bin/hw")
        let gnssModelName = deriveGNSSModelName(for: profile.soc.vendor)
        let edidIdentity = deriveDisplayEDID(for: profile)

        var deadBinHW: Set<String> = [
            "android.hardware.media.c2@1.0-service-goldfish",
            "android.hardware.neuralnetworks-service-sample-all",
            "android.hardware.neuralnetworks-service-sample-limited",
            "android.hardware.neuralnetworks-shim-service-sample",
            "android.hardware.camera.provider.ranchu"
        ]
        if !profile.systemFeatures.contains("android.hardware.biometrics.face") {
            deadBinHW.insert("android.hardware.biometrics.face-service.ranchu")
        }
        if backend == .customQemuHVF {
            deadBinHW.insert("android.hardware.graphics.allocator@3.0-service.ranchu")
            deadBinHW.insert("android.hardware.graphics.composer3-service.ranchu")
            deadBinHW.insert("android.hardware.biometrics.fingerprint-service.ranchu")
            deadBinHW.insert("android.hardware.biometrics.face-service.ranchu")
        }

        for entry in binHWEntries where entry.isRegularFile {
            let ext4Path = "/bin/hw/\(entry.name)"
            if deadBinHW.contains(entry.name) || (backend == .customQemuHVF && entry.name.contains("biometrics.face")) {
                ops.append(.removeFile(path: ext4Path))
                continue
            }

            let targetName = neutralizeVendorHALBinaryName(
                entry.name,
                halTag: halTag,
                manufacturer: profile.manufacturer
            )
            let isRenamed = targetName != entry.name

            let staged = stageDir.appendingPathComponent("binhw_\(targetName)")
            guard try await mutator.dumpFile(imageURL: imageURL, ext4Path: ext4Path, toHostURL: staged) else {
                continue
            }
            var data = try Data(contentsOf: staged)
            guard isELFBinary(data) else { continue }

            var changed = false
            if entry.name == "android.hardware.graphics.composer3-service.ranchu" {
                if patchDisplayEDID(in: &data, edid: edidIdentity) {
                    changed = true
                }
            }
            if entry.name.hasPrefix("android.hardware.graphics.allocator@3.0-service") {
                let isMaliAlloc = profile.gpu.vendor != .qualcommAdreno
                let allocMsg = isMaliAlloc
                    ? "ArmGrallocAllocator::dumpDebugInfo not implemented"
                    : "QtiGrallocAllocator::dumpDebugInfo not implemented"
                if applyNullTerminatedReplacements(
                    in: &data,
                    replacements: [("GoldfishAllocator::dumpDebugInfo is not implemented", allocMsg)]
                ) {
                    changed = true
                }
            }
            if entry.name == "android.hardware.thermal@2.0-service.mock" {
                if applyNullTerminatedReplacements(
                    in: &data,
                    replacements: [
                        ("test temperature sensor", "skin-therm"),
                        ("test cooling device", "gpu-0-cooling"),
                        ("Thermal HAL Service Mock 2.0 starting...", "Thermal HAL Service 2.0 starting..."),
                        ("android.hardware.thermal@2.0-service-mock", "android.hardware.thermal@2.0-service.\(halTag)")
                    ]
                ) {
                    changed = true
                }
                if patchThermalMockCoolingTypeToGPU(in: &data) {
                    changed = true
                }
            }
            if entry.name == "android.hardware.power.stats-service.example" {
                if applyNullTerminatedReplacements(
                    in: &data,
                    replacements: [
                        ("Rail1", "S1A_D"),
                        ("Rail2", "S2A_C"),
                        ("Rail3", "S3A_M")
                    ]
                ) {
                    changed = true
                }
            }
            if entry.name.hasPrefix("android.hardware.gnss") {
                if applyNullTerminatedReplacements(
                    in: &data,
                    replacements: [
                        ("Android Studio Emulator GPS", gnssModelName),
                        ("android.hardware.gnss-service.ranchu", "android.hardware.gnss-service.\(halTag)"),
                        ("qemu_pipe_open_ns failed", "gnss_chan_open_ns failed"),
                        ("qemu_pipe_open_ns", "gnss_chan_open_ns"),
                        ("qemu_pipe", "gnss_chan")
                    ]
                ) {
                    changed = true
                }
            }
            if data.range(of: Data("/dev/goldfish_".utf8)) != nil {
                if applyNullTerminatedReplacements(in: &data, replacements: Self.pipePathMappings) {
                    changed = true
                }
            }
            let hwDriverFamily = profile.gpu.vendor == .qualcommAdreno ? "adreno" : "mali"
            let hwShortTag = Self.deriveShortVendorTag(for: profile.soc.vendor)
            if applyNullTerminatedReplacements(in: &data, replacements: Self.vendorLibSonameRenames(for: hwDriverFamily, shortTag: hwShortTag)) {
                changed = true
            }
            if elfScrubber.scrub(in: &data, tokens: ELF64DynamicSymbolScrubber.symbolTokens(isMali: hwDriverFamily == "mali")).modified {
                changed = true
            }

            if changed || isRenamed {
                try data.write(to: staged, options: .atomic)
                let ctx: String
                if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: ext4Path) {
                    ctx = Self.neutralizeSELinuxContext(existing)
                } else {
                    ctx = Self.ctxVendorFile
                }
                let finalExt4 = "/bin/hw/\(targetName)"
                ops.append(
                    .writeFile(
                        hostURL: staged,
                        ext4Path: finalExt4,
                        uid: entry.uid,
                        gid: entry.gid,
                        modeOctal: permissionDigits(from: entry.modeOctal, fallback: "0755"),
                        selinuxContext: ctx
                    )
                )
                if isRenamed {
                    ops.append(.removeFile(path: ext4Path))
                    renamedPaths["/vendor/bin/hw/\(entry.name)"] = "/vendor/bin/hw/\(targetName)"
                }
            } else {
                try? FileManager.default.removeItem(at: staged)
            }
        }

        return renamedPaths
    }

    private func bakeVendorInitAndFileContexts(
        imageURL: URL,
        stageDir: URL,
        halTag: String,
        backend: HypervisorBackendKind,
        profile: DeviceProfile,
        renamedPaths: [String: String],
        mutator: Ext4OfflineMutator,
        ops: inout [Ext4BatchOperation]
    ) async throws {
        guard !renamedPaths.isEmpty else {
            return
        }

        let dropFaceHAL = !profile.systemFeatures.contains("android.hardware.biometrics.face") || backend == .customQemuHVF
        var deadInitRCs: Set<String> = [
            "android.hardware.media.c2@1.0-service-goldfish.rc",
            "android.hardware.neuralnetworks-service-sample-all.rc",
            "android.hardware.neuralnetworks-service-sample-limited.rc",
            "android.hardware.neuralnetworks-shim-service-sample.rc",
            "android.hardware.camera.provider.ranchu.rc"
        ]
        if dropFaceHAL {
            deadInitRCs.insert("face-default.rc")
        }
        if backend == .customQemuHVF {
            deadInitRCs.insert("android.hardware.graphics.allocator@3.0-service.ranchu.rc")
        }

        // Sort path replacements longest-first so prefix collisions never occur
        let sortedRenames = renamedPaths.sorted { $0.key.count > $1.key.count }

        // 1. Rewrite /etc/init/*.rc (remove dead sample/goldfish/unused .rc, update exec paths & neutralize .rc filenames)
        let initEntries = try await mutator.listDirectory(imageURL: imageURL, path: "/etc/init")
        for entry in initEntries where entry.isRegularFile && entry.name.hasSuffix(".rc") {
            let origPath = "/etc/init/\(entry.name)"
            if deadInitRCs.contains(entry.name) {
                ops.append(.removeFile(path: origPath))
                continue
            }
            var targetRCName = neutralizeVendorInitRCFilename(entry.name, halTag: halTag)
            if profile.manufacturer != .google && entry.name == "android.hardware.camera.provider@2.7-service-google.rc" {
                targetRCName = "android.hardware.camera.provider@2.7-service.\(halTag).rc"
            }
            let isRenamed = targetRCName != entry.name
            let staged = stageDir.appendingPathComponent("initrc_\(targetRCName)")
            guard try await mutator.dumpFile(imageURL: imageURL, ext4Path: origPath, toHostURL: staged) else {
                continue
            }
            let raw = try String(contentsOf: staged, encoding: .utf8)
            var updated = raw
            for (oldExec, newExec) in sortedRenames {
                updated = updated.replacingOccurrences(of: oldExec, with: newExec)
            }
            updated = updated
                .replacingOccurrences(of: "service vendor.biometrics.fingerprint-service.ranchu ", with: "service vendor.biometrics.fingerprint-service.\(halTag) ")
                .replacingOccurrences(of: "service vendor.camera-provider-ranchu ", with: "service vendor.camera-provider-\(halTag) ")
                .replacingOccurrences(of: "service vendor.gnss.ranchu ", with: "service vendor.gnss.\(halTag) ")
                .replacingOccurrences(of: "service vendor.thermal-hal-2-0-mock ", with: "service vendor.thermal-hal-2-0 ")
            if backend == .customQemuHVF, entry.name.contains("biometrics.fingerprint") {
                // Standalone QEMU HVF has no fingerprintlisten host pipe; remove unbacked RC & VINTF manifest cleanly.
                ops.append(.removeFile(path: origPath))
                continue
            }
            if profile.manufacturer != .google {
                updated = updated.replacingOccurrences(
                    of: "service vendor.camera-provider-2-7-google ",
                    with: "service vendor.camera-provider-2-7-\(halTag) "
                )
            }

            if updated != raw || isRenamed {
                try Data(updated.utf8).write(to: staged, options: .atomic)
                ops.append(
                    .writeFile(
                        hostURL: staged,
                        ext4Path: "/etc/init/\(targetRCName)",
                        uid: 0,
                        gid: 0,
                        modeOctal: "0644",
                        selinuxContext: Self.ctxVendorConfigs
                    )
                )
                if isRenamed {
                    ops.append(.removeFile(path: origPath))
                }
            } else {
                try? FileManager.default.removeItem(at: staged)
            }
        }

        // 2. Update /etc/init/hw/init.ranchu.rc binary paths & BT HCI UART symlink (keep service ranchu-net name for phase=net trigger)
        let hasCustomBuiltInKernel = FileManager.default.fileExists(
            atPath: hostEnvironment.guestNativeBinariesDirectory
                .appendingPathComponent("maddroid_gki61_arm64_Image.gz").path
        )
        let initRanchuStaged = stageDir.appendingPathComponent("init_ranchu_hw.rc")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/init/hw/init.ranchu.rc", toHostURL: initRanchuStaged) {
            let raw = try String(contentsOf: initRanchuStaged, encoding: .utf8)
            var updated = raw
            let hwFstabPath = "/vendor/etc/fstab.\(profile.soc.hardwareName)"
            updated = updated.replacingOccurrences(
                of: "/vendor/etc/fstab.ranchu",
                with: hwFstabPath
            )
            if !updated.contains("ro.boot.fstab_suffix") {
                updated = updated.replacingOccurrences(
                    of: "on early-init\n",
                    with: "on early-init\n    setprop ro.boot.fstab_suffix \(profile.soc.hardwareName)\n"
                )
            }
            let routerDaemonName = profile.soc.vendor == .qualcomm ? "cnss-daemon" : "wl_service"
            let routerServiceName = profile.soc.vendor == .qualcomm ? "vendor.cnss_daemon" : "vendor.wl_service"
            updated = updated.replacingOccurrences(
                of: "on post-fs-data && property:ro.boot.qemu.virtiowifi=1\n    start ranchu-net",
                with: """
                on post-fs-data
                    mkdir /data/vendor/wifi 0771 wifi wifi
                    mkdir /data/vendor/wifi/hostapd 0770 wifi wifi
                    start \(routerServiceName)
                    start ranchu-net

                service \(routerServiceName) /vendor/bin/\(routerDaemonName)
                    class core
                    user root
                    group root net_admin net_raw inet wifi
                    capabilities SYS_ADMIN NET_ADMIN NET_RAW NET_BIND_SERVICE DAC_OVERRIDE
                    oneshot
                    disabled
                """
            )
            updated = updated.replacingOccurrences(
                of: "symlink ${vendor.qemu.vport.bluetooth} /dev/bluetooth0",
                with: "symlink ${vendor.qemu.vport.bluetooth} /dev/ttyHS0"
            )
            updated = updated.replacingOccurrences(
                of: "service bt_vhci_forwarder /vendor/bin/bt_vhci_forwarder -virtio_console_dev=/dev/bluetooth0",
                with: "service vendor.bt_hci_svc /vendor/bin/bt_hci_svc --uart=/dev/ttyHS0"
            )
            if hasCustomBuiltInKernel {
                // Stage 5 custom built-in kernel has VirtIO/Wi-Fi/BT/zram/kgsl compiled =y;
                // skip dlkm_loader & zram.ko modprobe so /proc/modules stays 100% free of emulator modules.
                updated = updated.replacingOccurrences(
                    of: "    start vendor.dlkm_loader\n",
                    with: ""
                )
                updated = updated.replacingOccurrences(
                    of: "    exec u:r:modprobe:s0 -- /system/bin/modprobe -a -d /system/lib/modules zram.ko\n",
                    with: ""
                )
                updated = updated.replacingOccurrences(
                    of: "    setprop ro.cpuvulkan.version ${ro.boot.qemu.cpuvulkan.version}\n",
                    with: ""
                )
            }
            if backend == .customQemuHVF {
                // Standalone QEMU 11.1.3 HVF has no /dev/goldfish_pipe; disable goldfish host-pipe daemons
                // and select DRM/KMS display finder (/dev/dri/card0 via virtio-gpu-pci) + profile-authentic gralloc/DPI/HDR defaults.
                let grallocTag = deriveGrallocTag(for: profile)
                updated = updated
                    .replacingOccurrences(of: "    start qemu-props\n", with: "")
                    .replacingOccurrences(of: "    start qemu-adb-keys\n", with: "")
                    .replacingOccurrences(of: "    start qemu-device-state\n", with: "")
                    .replacingOccurrences(of: "    start qemu-props-bootcomplete\n", with: "")
                    .replacingOccurrences(
                        of: "on early-init\n",
                        with: "on early-init\n    setprop ro.vendor.hwcomposer.display_finder_mode drm\n    setprop ro.vendor.hwcomposer.mode client\n    setprop ro.hardware.gralloc \(grallocTag)\n    setprop ro.sf.lcd_density \(profile.display.densityDPI)\n    setprop ro.opengles.version 196608\n    setprop dalvik.vm.heapsize 576m\n    setprop debug.sf.latch_unsignaled 1\n    setprop debug.sf.disable_backpressure 1\n    setprop ro.surface_flinger.use_content_detection_for_refresh_rate false\n"
                    )
            }
            for (oldExec, newExec) in sortedRenames {
                updated = updated.replacingOccurrences(of: oldExec, with: newExec)
            }
            try Data(updated.utf8).write(to: initRanchuStaged, options: .atomic)
            let targetInitHWPath = backend == .customQemuHVF
                ? "/etc/init/hw/init.\(profile.soc.hardwareName).rc"
                : "/etc/init/hw/init.ranchu.rc"
            ops.append(
                .writeFile(
                    hostURL: initRanchuStaged,
                    ext4Path: targetInitHWPath,
                    uid: 0,
                    gid: 0,
                    modeOctal: "0600",
                    selinuxContext: Self.ctxVendorConfigs
                )
            )
            if backend == .customQemuHVF {
                ops.append(.removeFile(path: "/etc/init/hw/init.ranchu.rc"))
            }
            // Lock /vendor/etc/init/hw directory to root-only 0700 so unprivileged apps/shell cannot enumerate hw init scripts
            ops.append(.setPermissions(path: "/etc/init/hw", uid: 0, gid: 0, modeOctal: "0700", isDirectory: true))
        }

        // 2a. Migrate /vendor/etc/fstab.ranchu -> /vendor/etc/fstab.<hardwareName> (0640 root:system) & delete literal fstab.ranchu
        let fstabRanchuStaged = stageDir.appendingPathComponent("fstab_hw_functional")
        if backend == .customQemuHVF {
            let ufsFstab = StealthRamdiskBuilder.buildCustomQemuUFSFstab()
            try Data(ufsFstab.utf8).write(to: fstabRanchuStaged, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: fstabRanchuStaged,
                    ext4Path: "/etc/fstab.\(profile.soc.hardwareName)",
                    uid: 0,
                    gid: 1000,
                    modeOctal: "0640",
                    selinuxContext: Self.ctxVendorConfigs
                )
            )
            if try await mutator.fileExists(imageURL: imageURL, ext4Path: "/etc/fstab.ranchu") {
                ops.append(.removeFile(path: "/etc/fstab.ranchu"))
            }
        } else if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/fstab.ranchu", toHostURL: fstabRanchuStaged) {
            let rawFstab = try String(contentsOf: fstabRanchuStaged, encoding: .utf8)
            var cleanedFstab = rawFstab.replacingOccurrences(of: ",encryptable=userdata", with: "")
            cleanedFstab = cleanedFstab.replacingOccurrences(of: "zramsize=75%", with: "zramsize=4294967296")
            try Data(cleanedFstab.utf8).write(to: fstabRanchuStaged, options: .atomic)
            ops.append(
                .writeFile(
                    hostURL: fstabRanchuStaged,
                    ext4Path: "/etc/fstab.\(profile.soc.hardwareName)",
                    uid: 0,
                    gid: 1000,
                    modeOctal: "0640",
                    selinuxContext: Self.ctxVendorConfigs
                )
            )
            ops.append(.removeFile(path: "/etc/fstab.ranchu"))
        }

        // 2b. Clean emulator comments & /dev/goldfish_* from /vendor/ueventd.rc AND /vendor/etc/ueventd.rc
        //     and add native Stage 5/6 /dev/kgsl-* rules
        if hasCustomBuiltInKernel {
            for ueventPath in ["/ueventd.rc", "/etc/ueventd.rc"] {
                let ueventdStaged = stageDir.appendingPathComponent("vendor_ueventd_\(ueventPath.replacingOccurrences(of: "/", with: "_"))")
                if try await mutator.dumpFile(imageURL: imageURL, ext4Path: ueventPath, toHostURL: ueventdStaged) {
                    let rawU = try String(contentsOf: ueventdStaged, encoding: .utf8)
                    var uLines = rawU.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
                    uLines.removeAll { line in
                        line.contains("running under the Android emulator")
                            || line.contains("/dev/goldfish_")
                            || line.contains("# logcat virtconsole")
                    }
                    var uText = uLines.joined(separator: "\n")
                    if !uText.contains("/dev/kgsl-3d0") {
                        uText += "\n/dev/kgsl-3d0              0666   root       root\n"
                        uText += "/dev/kgsl-sync             0666   root       root\n"
                        uText += "/dev/kgsl-iommu            0666   root       root\n"
                    }
                    if uText != rawU {
                        try Data(uText.utf8).write(to: ueventdStaged, options: .atomic)
                        ops.append(
                            .writeFile(
                                hostURL: ueventdStaged,
                                ext4Path: ueventPath,
                                uid: 0,
                                gid: 0,
                                modeOctal: "0600",
                                selinuxContext: Self.ctxVendorConfigs
                            )
                        )
                    } else {
                        ops.append(.setPermissions(path: ueventPath, uid: 0, gid: 0, modeOctal: "0600", isDirectory: false))
                    }
                }
            }
        }

        // 3. Synchronize /etc/selinux/vendor_file_contexts so restorecon matches every renamed binary path
        let fcStaged = stageDir.appendingPathComponent("vendor_file_contexts")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/selinux/vendor_file_contexts", toHostURL: fcStaged) {
            let raw = try String(contentsOf: fcStaged, encoding: .utf8)
            var updated = raw
            for (oldExec, newExec) in sortedRenames {
                let escapedOld = oldExec.replacingOccurrences(of: ".", with: "\\.")
                let escapedNew = newExec.replacingOccurrences(of: ".", with: "\\.")
                updated = updated.replacingOccurrences(of: escapedOld, with: escapedNew)
                updated = updated.replacingOccurrences(of: oldExec, with: newExec)
            }
            let isMali = profile.gpu.vendor != .qualcommAdreno
            updated = updated.replacingOccurrences(
                of: "android\\.hardware\\.audio\\.service.ranchu",
                with: "android\\.hardware\\.audio\\.service\\.\(halTag)"
            )
            updated = updated.replacingOccurrences(
                of: "/vendor/lib(64)?/libandroidemu\\.so",
                with: isMali ? "/vendor/lib(64)?/libarm_hw_sys\\.so" : "/vendor/lib(64)?/libqti_hw_sys\\.so"
            )
            updated = updated.replacingOccurrences(
                of: "/vendor/lib(64)?/libGoldfishProfiler\\.so",
                with: isMali ? "/vendor/lib(64)?/libarm_gpu_profiler\\.so" : "/vendor/lib(64)?/libqti_gpu_profiler\\.so"
            )
            updated = updated.replacingOccurrences(
                of: "/dev/bluetooth0",
                with: "/dev/ttyHS0"
            )
            if hasCustomBuiltInKernel && !updated.contains("/dev/kgsl-3d0") {
                updated += "\n/dev/kgsl-3d0            u:object_r:gpu_device:s0\n"
                updated += "/dev/kgsl-sync           u:object_r:gpu_device:s0\n"
                updated += "/dev/kgsl-iommu          u:object_r:gpu_device:s0\n"
            }
            var deadContextSubstrings = [
                "vulkan\\.ranchu\\.so",
                "libEGL_emulation\\.so",
                "libGLESv1_CM_emulation\\.so",
                "libGLESv2_emulation\\.so",
                "goldfish_codec2",
                "media\\.c2@1\\.0-service-goldfish",
                "neuralnetworks-service-sample",
                "neuralnetworks-shim-service-sample",
                "camera\\.provider\\.ranchu",
                "android\\.hardware\\.sensors@2\\.1-impl\\.ranchu\\.so",
                "android\\.hardware\\.audio@7\\.1-impl\\.ranchu\\.so",
                "android\\.hardware\\.graphics\\.mapper@3\\.0-impl-ranchu\\.so"
            ]
            if hasCustomBuiltInKernel {
                deadContextSubstrings.append(contentsOf: [
                    "/dev/goldfish_pipe",
                    "/dev/goldfish_sync",
                    "/dev/goldfish_address_space"
                ])
            }
            if dropFaceHAL {
                deadContextSubstrings.append("face-service\\.ranchu")
            }
            if backend == .customQemuHVF {
                deadContextSubstrings.append(contentsOf: [
                    "/dev/block/vda",
                    "/dev/block/vdb",
                    "/dev/block/vdc",
                    "/dev/block/vdd",
                    "/dev/block/vde"
                ])
            }
            updated = updated
                .split(separator: "\n", omittingEmptySubsequences: false)
                .filter { line in
                    if line.hasPrefix("#line ") { return false }
                    return !deadContextSubstrings.contains { line.contains($0) }
                }
                .joined(separator: "\n")
            if backend == .customQemuHVF {
                let grallocTag = deriveGrallocTag(for: profile)
                let ufsBlockContexts = """

                /dev/block/sda                                              u:object_r:system_block_device:s0
                /dev/block/sda1                                             u:object_r:system_block_device:s0
                /dev/block/sda2                                             u:object_r:system_block_device:s0
                /dev/block/sdb                                              u:object_r:userdata_block_device:s0
                /dev/block/sdb1                                             u:object_r:userdata_block_device:s0
                /dev/block/sdc                                              u:object_r:metadata_block_device:s0
                /dev/block/sdc1                                             u:object_r:metadata_block_device:s0
                /dev/block/platform/4010000000\\.pcie/by-name/vbmeta        u:object_r:system_block_device:s0
                /dev/block/platform/4010000000\\.pcie/by-name/super         u:object_r:system_block_device:s0
                /dev/block/platform/4010000000\\.pcie/by-name/userdata      u:object_r:userdata_block_device:s0
                /dev/block/platform/4010000000\\.pcie/by-name/metadata      u:object_r:metadata_block_device:s0
                /dev/block/by-name/vbmeta                                   u:object_r:system_block_device:s0
                /dev/block/by-name/super                                    u:object_r:system_block_device:s0
                /dev/block/by-name/userdata                                 u:object_r:userdata_block_device:s0
                /dev/block/by-name/metadata                                 u:object_r:metadata_block_device:s0
                /vendor/bin/hw/android\\.hardware\\.graphics\\.allocator-service\\.\(halTag)   u:object_r:hal_graphics_allocator_default_exec:s0
                /vendor/lib64/hw/mapper\\.\(grallocTag)\\.so                u:object_r:same_process_hal_file:s0
                /vendor/lib64/libhw_gralloc_drv\\.so                        u:object_r:same_process_hal_file:s0
                /vendor/lib64/libhw_gralloc4_util\\.so                      u:object_r:same_process_hal_file:s0
                /vendor/lib64/libcp\\.so                                    u:object_r:same_process_hal_file:s0
                /vendor/lib64/libhw_compat\\.so                             u:object_r:same_process_hal_file:s0
                /vendor/lib64/libsp\\.so                                    u:object_r:same_process_hal_file:s0
                /vendor/lib64/libbshw\\.so                                  u:object_r:same_process_hal_file:s0
                /vendor/lib64/libdmabufh_hw\\.so                            u:object_r:same_process_hal_file:s0
                /vendor/lib64/libgrallocty_hw\\.so                          u:object_r:same_process_hal_file:s0
                /vendor/lib64/android\\.hardware\\.graphics\\.common-V7-ndk\\.so u:object_r:same_process_hal_file:s0
                /vendor/lib64/libuh\\.so                                    u:object_r:same_process_hal_file:s0
                """
                updated += ufsBlockContexts + "\n"
            }
            updated = Self.neutralizeSELinuxContext(updated)
            if updated != raw {
                try Data(updated.utf8).write(to: fcStaged, options: .atomic)
                let fcCtx: String
                if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/etc/selinux/vendor_file_contexts") {
                    fcCtx = existing
                } else {
                    fcCtx = Self.ctxVendorConfigs
                }
                ops.append(
                    .writeFile(
                        hostURL: fcStaged,
                        ext4Path: "/etc/selinux/vendor_file_contexts",
                        uid: 0,
                        gid: 1000,
                        modeOctal: "0640",
                        selinuxContext: fcCtx
                    )
                )
            } else {
                ops.append(.setPermissions(path: "/etc/selinux/vendor_file_contexts", uid: 0, gid: 1000, modeOctal: "0640", isDirectory: false))
            }
        }

        // 3b. Neutralize emulator SELinux type names in vendor_property_contexts, vendor_sepolicy.cil,
        //     and precompiled_sepolicy (exact equal-length policydb symtab[SYM_TYPES] rename), then lock to 0640 root:system.
        let pcStaged = stageDir.appendingPathComponent("vendor_property_contexts")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/selinux/vendor_property_contexts", toHostURL: pcStaged) {
            let rawPC = try String(contentsOf: pcStaged, encoding: .utf8)
            let cleanedPC = Self.neutralizeSELinuxContext(
                rawPC
                    .split(separator: "\n", omittingEmptySubsequences: false)
                    .filter { !$0.hasPrefix("#line ") }
                    .joined(separator: "\n")
            )
            if cleanedPC != rawPC {
                try Data(cleanedPC.utf8).write(to: pcStaged, options: .atomic)
                let pcCtx: String
                if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/etc/selinux/vendor_property_contexts") {
                    pcCtx = existing
                } else {
                    pcCtx = Self.ctxVendorConfigs
                }
                ops.append(
                    .writeFile(
                        hostURL: pcStaged,
                        ext4Path: "/etc/selinux/vendor_property_contexts",
                        uid: 0,
                        gid: 1000,
                        modeOctal: "0640",
                        selinuxContext: pcCtx
                    )
                )
            } else {
                ops.append(.setPermissions(path: "/etc/selinux/vendor_property_contexts", uid: 0, gid: 1000, modeOctal: "0640", isDirectory: false))
            }
        }

        let cilStaged = stageDir.appendingPathComponent("vendor_sepolicy.cil")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/selinux/vendor_sepolicy.cil", toHostURL: cilStaged) {
            let rawCil = try String(contentsOf: cilStaged, encoding: .utf8)
            let cleanedCil = Self.neutralizeSELinuxContext(rawCil)
            if cleanedCil != rawCil {
                try Data(cleanedCil.utf8).write(to: cilStaged, options: .atomic)
                let cilCtx: String
                if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/etc/selinux/vendor_sepolicy.cil") {
                    cilCtx = existing
                } else {
                    cilCtx = Self.ctxVendorConfigs
                }
                ops.append(
                    .writeFile(
                        hostURL: cilStaged,
                        ext4Path: "/etc/selinux/vendor_sepolicy.cil",
                        uid: 0,
                        gid: 1000,
                        modeOctal: "0640",
                        selinuxContext: cilCtx
                    )
                )
            } else {
                ops.append(.setPermissions(path: "/etc/selinux/vendor_sepolicy.cil", uid: 0, gid: 1000, modeOctal: "0640", isDirectory: false))
            }
        }

        let precompStaged = stageDir.appendingPathComponent("precompiled_sepolicy")
        if try await mutator.dumpFile(imageURL: imageURL, ext4Path: "/etc/selinux/precompiled_sepolicy", toHostURL: precompStaged) {
            var policyData = try Data(contentsOf: precompStaged)
            if Self.neutralizePrecompiledSEPolicy(in: &policyData) > 0 {
                try policyData.write(to: precompStaged, options: .atomic)
                let preCtx: String
                if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: "/etc/selinux/precompiled_sepolicy") {
                    preCtx = existing
                } else {
                    preCtx = Self.ctxVendorConfigs
                }
                ops.append(
                    .writeFile(
                        hostURL: precompStaged,
                        ext4Path: "/etc/selinux/precompiled_sepolicy",
                        uid: 0,
                        gid: 1000,
                        modeOctal: "0640",
                        selinuxContext: preCtx
                    )
                )
            } else {
                ops.append(.setPermissions(path: "/etc/selinux/precompiled_sepolicy", uid: 0, gid: 1000, modeOctal: "0640", isDirectory: false))
            }
        }

        for selinuxLockedPath in [
            "/etc/selinux/plat_pub_versioned.cil",
            "/etc/selinux/selinux_denial_metadata"
        ] {
            if try await mutator.fileExists(imageURL: imageURL, ext4Path: selinuxLockedPath) {
                ops.append(.setPermissions(path: selinuxLockedPath, uid: 0, gid: 1000, modeOctal: "0640", isDirectory: false))
            }
        }
    }

    private static func deriveShortVendorTag(for vendor: SoCVendor) -> String {
        switch vendor {
        case .qualcomm: return "qti"
        case .samsungExynos: return "exy"
        case .mediaTek: return "mtk"
        case .googleTensor: return "gs"
        case .arm: return "arm"
        }
    }

    private func deriveHalVendorTag(for vendor: SoCVendor) -> String {
        switch vendor {
        case .qualcomm: return "qti"
        case .samsungExynos: return "exynos"
        case .mediaTek: return "mtk"
        case .googleTensor: return "gs"
        case .arm: return "arm"
        }
    }

    private func deriveGrallocTag(for profile: DeviceProfile) -> String {
        if profile.soc.boardPlatform.utf8.count <= 7 {
            return profile.soc.boardPlatform
        }
        return deriveHalVendorTag(for: profile.soc.vendor)
    }

    /// B3a: Strictly equal-length vendor-only SELinux type renames (longest-first).
    /// Linux kernel `policydb.c::type_read()` parses `symtab[SYM_TYPES]` as `[len:u32, value:u32, prop:u32, bounds:u32, key[len]]`
    /// and hashes keys dynamically on load, so equal-length renames preserve 100% binary policy integrity with zero boot overhead.
    public static let selinuxTypeRenames: [(String, String)] = [
        ("mac80211_create_radios_exec", "wlan_phy_init_hal_serv_exec"),
        ("goldfish_system_setup_exec",  "oem_sys_domain_config_exec"),
        ("qemu_export_property_exec",   "oem_prop_sync_daemon_exec"),
        ("bt_vhci_forwarder_exec",      "hal_bluetooth_hci_exec"),
        ("mac80211_create_radios",      "wlan_phy_init_hal_serv"),
        ("goldfish_system_setup",       "oem_sys_domain_config"),
        ("vendor_qemu_adb_prop",        "vendor_oemc_adb_prop"),
        ("qemu_export_property",        "oem_prop_sync_daemon"),
        ("goldfish_setup_exec",         "oem_net_config_exec"),
        ("bt_vhci_forwarder",           "hal_bluetooth_hci"),
        ("goldfish_ip_exec",            "oem_ip_tool_exec"),
        ("vendor_qemu_prop",            "vendor_oemc_prop"),
        ("qemu_props_exec",             "oem_hw_ctl_exec"),
        ("dhcpclient_exec",             "oem_net_dh_exec"),
        ("goldfish_setup",              "oem_net_config"),
        ("goldfish_ip",                 "oem_ip_tool"),
        ("qemu_device",                 "oem_io_cdev"),
        ("qemu_props",                  "oem_hw_ctl"),
        ("dhcpclient",                  "oem_net_dh")
    ]

    internal static func neutralizeSELinuxContext(_ text: String) -> String {
        var out = text
        for (oldType, newType) in selinuxTypeRenames {
            out = out.replacingOccurrences(of: oldType, with: newType)
        }
        return out
    }

    public static func neutralizePrecompiledSEPolicy(in data: inout Data) -> Int {
        var renamedCount = 0
        for (oldType, newType) in selinuxTypeRenames {
            let oldBytes = Data(oldType.utf8)
            let newBytes = Data(newType.utf8)
            guard oldBytes.count == newBytes.count else { continue }
            let expectedLen = UInt32(oldBytes.count)
            var searchStart = data.startIndex
            while searchStart < data.endIndex,
                  let range = data.range(of: oldBytes, in: searchStart..<data.endIndex) {
                let idx = range.lowerBound
                if idx >= 16 {
                    let hdrLen = readUInt32LE(from: data, at: idx - 16)
                    let hdrVal = readUInt32LE(from: data, at: idx - 12)
                    let hdrBounds = readUInt32LE(from: data, at: idx - 4)
                    if hdrLen == expectedLen && hdrVal > 0 && hdrVal < 65536 && hdrBounds == 0 {
                        data.replaceSubrange(range, with: newBytes)
                        renamedCount += 1
                    }
                }
                searchStart = range.upperBound
            }
        }
        return renamedCount
    }

    private static func readUInt32LE(from data: Data, at offset: Int) -> UInt32 {
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1]) << 8
        let b2 = UInt32(data[offset + 2]) << 16
        let b3 = UInt32(data[offset + 3]) << 24
        return b0 | b1 | b2 | b3
    }

    private func neutralizeVendorHALBinaryName(
        _ name: String,
        halTag: String,
        manufacturer: DeviceManufacturer
    ) -> String {
        if name == "libgoldfish-rild" {
            return halTag == "qti" ? "qcrild" : "\(halTag)rild"
        }
        if manufacturer != .google && name == "android.hardware.camera.provider@2.7-service-google" {
            return "android.hardware.camera.provider@2.7-service.\(halTag)"
        }
        if name.hasSuffix(".ranchu") {
            return String(name.dropLast(".ranchu".count)) + ".\(halTag)"
        }
        if name.hasSuffix(".mock") {
            return String(name.dropLast(".mock".count)) + ".\(halTag)"
        }
        if name.hasSuffix(".software") {
            return String(name.dropLast(".software".count)) + ".\(halTag)"
        }
        if name.hasSuffix(".example") {
            return String(name.dropLast(".example".count)) + ".\(halTag)"
        }
        return name
    }

    private func neutralizeVendorInitRCFilename(_ name: String, halTag: String) -> String {
        if name == "rild_goldfish.rc" {
            return halTag == "qti" ? "qcrild.rc" : "\(halTag)rild.rc"
        }
        var out = name
        out = out.replacingOccurrences(of: ".ranchu.rc", with: ".\(halTag).rc")
        out = out.replacingOccurrences(of: ".software.rc", with: ".\(halTag).rc")
        out = out.replacingOccurrences(of: ".example.rc", with: ".\(halTag).rc")
        out = out.replacingOccurrences(of: ".mock.rc", with: ".\(halTag).rc")
        return out
    }

    private func deriveRilVendorTag4(for vendor: SoCVendor) -> String {
        switch vendor {
        case .qualcomm: return "Qcom"
        case .samsungExynos: return "Exyn"
        case .mediaTek: return "Mtk0"
        case .googleTensor: return "GTr0"
        case .arm: return "Oem0"
        }
    }

    private func patchVendorELFIfNeeded(
        imageURL: URL,
        ext4Path: String,
        targetExt4Path: String?,
        fileName: String,
        entry: Ext4DirectoryEntry,
        stageDir: URL,
        defaultContext: String,
        driverFamily: String,
        shortTag: String = "qti",
        scrubPixelCameraTags: Bool = false,
        mutator: Ext4OfflineMutator,
        ops: inout [Ext4BatchOperation]
    ) async throws {
        let isOpenglLogLib = fileName == "libOpenglSystemCommon.so"
            || fileName == "libOpenglCodecCommon.so"
            || fileName == "libGLESv2_enc.so"
            || fileName == "libGLESv1_enc.so"
            || fileName == "libvulkan_enc.so"
            || fileName == "libGoldfishProfiler.so"
            || fileName == "libandroidemu.so"
            || fileName == "lib_renderControl_enc.so"
            || fileName.contains("graphics.mapper")
        let isRenamedTarget = targetExt4Path != nil
        let isRelevantVendorELF = isRenamedTarget
            || isOpenglLogLib
            || fileName.contains("vulkan")
            || fileName.contains("goldfish")
            || fileName.contains("Goldfish")
            || fileName.contains("ranchu")
            || fileName.contains("cuttlefish")
            || fileName.contains("Opengl")
            || fileName.contains("androidemu")
            || fileName.contains("renderControl")
            || fileName.contains("GLES")
            || fileName.contains("EGL")
            || fileName.contains("gralloc")
            || fileName.contains("camera")
            || fileName.contains("audio")
            || fileName.contains("fingerprint")
            || fileName.contains("gnss")
            || fileName.contains("sensors")
            || fileName.contains("qemu")
            || fileName.contains("ril")
            || fileName.contains("wifi")
            || fileName.contains("modem")
            || fileName.contains("gatekeeper")
            || fileName.contains("keymint")
            || fileName.contains("biometrics")
            || fileName.contains("media")
            || fileName.contains("codec")
            || fileName.contains("surface")
            || fileName.contains("composer")
            || fileName.contains("display")
            || fileName.contains("net")
            || fileName.contains("dhcp")
            || fileName.contains("bluetooth")
            || fileName.contains("thermal")
            || fileName.contains("power")
            || fileName.contains("drm")
            || fileName.contains("vibrator")
            || fileName.contains("light")
            || fileName.contains("usb")
            || fileName.contains("health")
        guard isRelevantVendorELF else {
            return
        }

        let safeName = ext4Path.replacingOccurrences(of: "/", with: "_")
        let staged = stageDir.appendingPathComponent("elf\(safeName)")
        guard try await mutator.dumpFile(imageURL: imageURL, ext4Path: ext4Path, toHostURL: staged) else {
            return
        }
        var data = try Data(contentsOf: staged)
        guard isELFBinary(data) else {
            try? FileManager.default.removeItem(at: staged)
            return
        }

        var changed = false
        if data.range(of: Data("/dev/goldfish_".utf8)) != nil {
            if applyNullTerminatedReplacements(in: &data, replacements: Self.pipePathMappings) {
                changed = true
            }
        }
        if applyNullTerminatedReplacements(in: &data, replacements: Self.vendorLibSonameRenames(for: driverFamily, shortTag: shortTag)) {
            changed = true
        }
        if let finalPath = targetExt4Path {
            let finalName = (finalPath as NSString).lastPathComponent
            if finalName != fileName, finalName.utf8.count <= fileName.utf8.count {
                if applyNullTerminatedReplacements(in: &data, replacements: [(fileName, finalName)]) {
                    changed = true
                }
            }
        }
        let isMali = driverFamily == "mali"
        if elfScrubber.scrub(in: &data, tokens: ELF64DynamicSymbolScrubber.symbolTokens(isMali: isMali)).modified {
            changed = true
        }
        if isOpenglLogLib {
            if elfScrubber.scrubRodataStrings(
                in: &data,
                replacements: Self.openglLogTagReplacements(isMali: isMali) + Self.gpuRodataScrubReplacements(isMali: isMali)
            ) {
                changed = true
            }
            if elfScrubber.scrubRodataSubstrings(
                in: &data,
                equalLengthReplacements: Self.gpuRodataSubstringReplacements(isMali: isMali)
            ) {
                changed = true
            }
        }
        if fileName == "libgooglecamerahwl_impl.so" {
            if applyNullTerminatedReplacements(
                in: &data,
                replacements: [
                    ("emu_camera_back.json", "\(shortTag)_camera_back.json"),
                    ("emu_camera_front.json", "\(shortTag)_camera_front.json"),
                    ("emu_camera_depth.json", "\(shortTag)_camera_depth.json")
                ]
            ) {
                changed = true
            }
        }
        if scrubPixelCameraTags && (fileName == "libgooglecamerahal.so" || fileName == "libgooglecamerahwl_impl.so") {
            if elfScrubber.scrubRodataStrings(
                in: &data,
                replacements: [
                    ("com.google.pixel.experimental2016", "com.oem.camera.vendor.control2016"),
                    ("com.google.pixel.experimental2017", "com.oem.camera.vendor.control2017"),
                    ("com.google.pixel.experimental2019", "com.oem.camera.vendor.control2019"),
                    ("com.google.hal.logicalcamera", "com.qti.camera.logicalsensor"),
                    ("com.google.internal", "com.qti.camera.ctrl"),
                    ("hdrplus.PayloadFrames", "mfhdr.PayloadFrames00"),
                    ("SwDenoiseEnabled", "HwDenoiseEnabled")
                ]
            ) {
                changed = true
            }
        }
        if fileName.contains("audio@7.1-impl") {
            let audioVendorTag: String
            switch shortTag {
            case "gs":  audioVendorTag = "tensor"
            case "qti": audioVendorTag = "qcom00"
            case "exy": audioVendorTag = "exynos"
            case "mtk": audioVendorTag = "mtk000"
            default:    audioVendorTag = "arm_hw"
            }
            if elfScrubber.scrubRodataStrings(
                in: &data,
                replacements: [
                    ("android.hardware.audio@7.1-impl.ranchu", "android.hardware.audio@7.1-impl.\(audioVendorTag)")
                ]
            ) {
                changed = true
            }
        }
        if fileName == "libandroidemu.so" {
            let oldTag = Data([0]) + Data("androidemu".utf8) + Data([0])
            let newTag = Data([0]) + Data((isMali ? "arm_hal_hl" : "qti_hal_hl").utf8) + Data([0])
            var cursor = data.startIndex
            while cursor < data.endIndex,
                  let range = data.range(of: oldTag, in: cursor..<data.endIndex) {
                data.replaceSubrange(range, with: newTag)
                changed = true
                cursor = range.upperBound
            }
        }

        if changed || isRenamedTarget {
            try data.write(to: staged, options: .atomic)
            let ctx: String
            if let existing = try await mutator.readSELinuxContext(imageURL: imageURL, ext4Path: ext4Path) {
                ctx = Self.neutralizeSELinuxContext(existing)
            } else {
                ctx = defaultContext
            }
            let destPath: String
            if let explicitDest = targetExt4Path {
                destPath = explicitDest
            } else {
                destPath = ext4Path
            }
            ops.append(
                .writeFile(
                    hostURL: staged,
                    ext4Path: destPath,
                    uid: entry.uid,
                    gid: entry.gid,
                    modeOctal: permissionDigits(from: entry.modeOctal, fallback: "0644"),
                    selinuxContext: ctx
                )
            )
            if destPath != ext4Path {
                ops.append(.removeFile(path: ext4Path))
            }
        } else {
            try? FileManager.default.removeItem(at: staged)
        }
    }

    // MARK: - Companion Sysdir Symlinks & Stamp Cache

    private func linkCompanionSysdirFiles(sdkSysdir: URL, kernelDir: URL, sysdirURL: URL) throws {
        let fm = FileManager.default
        let stockLinks = [
            "vendor.img",
            "encryptionkey.img",
            "userdata.img",
            "advancedFeatures.ini",
            "build.prop",
            "package.xml",
            "source.properties",
            "NOTICE.txt"
        ]
        for fileName in stockLinks {
            let src = sdkSysdir.appendingPathComponent(fileName)
            guard fm.fileExists(atPath: src.path) else { continue }
            let dst = sysdirURL.appendingPathComponent(fileName)
            try replaceSymlink(at: dst, destination: src)
        }

        // Point sysdir/data -> kernelDir/data (contains per-VM customized SIM modem_simulator!)
        let stagedDataDir = kernelDir.appendingPathComponent("data", isDirectory: true)
        let stockDataDir = sdkSysdir.appendingPathComponent("data", isDirectory: true)
        let dataTarget = fm.fileExists(atPath: stagedDataDir.path) ? stagedDataDir : stockDataDir
        if fm.fileExists(atPath: dataTarget.path) {
            try replaceSymlink(at: sysdirURL.appendingPathComponent("data"), destination: dataTarget)
        }

        let kernelImg = kernelDir.appendingPathComponent("Image.gz")
        if fm.fileExists(atPath: kernelImg.path) {
            try replaceSymlink(at: sysdirURL.appendingPathComponent("kernel-ranchu"), destination: kernelImg)
        }
        let ramdiskImg = kernelDir.appendingPathComponent("ramdisk-stealth.img")
        if fm.fileExists(atPath: ramdiskImg.path) {
            try replaceSymlink(at: sysdirURL.appendingPathComponent("ramdisk.img"), destination: ramdiskImg)
        }
    }

    private func replaceSymlink(at linkURL: URL, destination: URL) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: linkURL.path) || (try? fm.destinationOfSymbolicLink(atPath: linkURL.path)) != nil {
            try fm.removeItem(at: linkURL)
        }
        try fm.createSymbolicLink(at: linkURL, withDestinationURL: destination)
    }

    private func extractOrCacheSwiftShaderEGLBinaries(
        workDir: URL,
        mutator: Ext4OfflineMutator
    ) async throws -> (egl: URL, gles1: URL, gles2: URL)? {
        let fm = FileManager.default
        let cacheDir = hostEnvironment.storageRoot
            .appendingPathComponent("cache", isDirectory: true)
            .appendingPathComponent("swiftshader-arm64", isDirectory: true)
        let eglURL = cacheDir.appendingPathComponent("libEGL_swiftshader.so")
        let gles1URL = cacheDir.appendingPathComponent("libGLESv1_CM_swiftshader.so")
        let gles2URL = cacheDir.appendingPathComponent("libGLESv2_swiftshader.so")

        if fm.fileExists(atPath: eglURL.path),
           fm.fileExists(atPath: gles1URL.path),
           fm.fileExists(atPath: gles2URL.path) {
            return (eglURL, gles1URL, gles2URL)
        }

        let api31SystemImg = hostEnvironment
            .systemImageDirectory(for: .android12API31)
            .appendingPathComponent("system.img")
        guard fm.fileExists(atPath: api31SystemImg.path),
              superEditor.isAndroidSuperGPTImage(at: api31SystemImg) else {
            return nil
        }

        let extractDir = workDir.appendingPathComponent("swiftshader_extract", isDirectory: true)
        try fm.createDirectory(at: extractDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: extractDir) }

        let layout = try superEditor.extractSuperPartitions(from: api31SystemImg, into: extractDir)
        guard let vendorPart = layout.partitions.first(where: { $0.name == "vendor" }) else {
            return nil
        }

        try fm.createDirectory(at: cacheDir, withIntermediateDirectories: true)
        let okEgl = try await mutator.dumpFile(imageURL: vendorPart.fileURL, ext4Path: "/lib64/egl/libEGL_swiftshader.so", toHostURL: eglURL)
        let okGles1 = try await mutator.dumpFile(imageURL: vendorPart.fileURL, ext4Path: "/lib64/egl/libGLESv1_CM_swiftshader.so", toHostURL: gles1URL)
        let okGles2 = try await mutator.dumpFile(imageURL: vendorPart.fileURL, ext4Path: "/lib64/egl/libGLESv2_swiftshader.so", toHostURL: gles2URL)
        guard okEgl && okGles1 && okGles2 else {
            return nil
        }
        return (eglURL, gles1URL, gles2URL)
    }

    private struct CachedMinigbmStack {
        let allocatorService: URL
        let composer3Service: URL
        let composer3V4Ndk: URL
        let drmCommonV1Ndk: URL
        let libJsonCpp: URL
        let libOpenglSystemCommon: URL
        let libRenderControlEnc: URL
        let libGLESv1Enc: URL
        let libGLESv2Enc: URL
        let libOpenglCodecCommon: URL
        let mapperMinigbm: URL
        let libMinigbmGralloc: URL
        let libMinigbmGralloc4Utils: URL
        let libCpp: URL
        let libDmabufHeap: URL
        let libGrallocTypes: URL
        let libBase: URL
        let libGraphicsCommonV7: URL
        let libUI: URL
        let composer21Resources: URL
        let composer22Resources: URL
    }

    private func extractOrCacheMinigbmStack(workDir: URL) async throws -> CachedMinigbmStack? {
        let fm = FileManager.default
        let cacheDir = hostEnvironment.storageRoot
            .appendingPathComponent("cache", isDirectory: true)
            .appendingPathComponent("minigbm-arm64", isDirectory: true)

        let mappings: [(srcRel: String, dstName: String)] = [
            ("bin/hw/android.hardware.graphics.allocator-service.minigbm", "android.hardware.graphics.allocator-service.minigbm"),
            ("bin/hw/android.hardware.graphics.composer3-service.ranchu", "android.hardware.graphics.composer3-service.ranchu"),
            ("lib64/android.hardware.graphics.composer3-V4-ndk.so", "android.hardware.graphics.composer3-V4-ndk.so"),
            ("lib64/android.hardware.drm.common-V1-ndk.so", "android.hardware.drm.common-V1-ndk.so"),
            ("lib64/libjsoncpp.so", "libjsoncpp.so"),
            ("lib64/libOpenglSystemCommon.so", "libOpenglSystemCommon.so"),
            ("lib64/lib_renderControl_enc.so", "lib_renderControl_enc.so"),
            ("lib64/libGLESv1_enc.so", "libGLESv1_enc.so"),
            ("lib64/libGLESv2_enc.so", "libGLESv2_enc.so"),
            ("lib64/libOpenglCodecCommon.so", "libOpenglCodecCommon.so"),
            ("lib64/hw/mapper.minigbm.so", "mapper.minigbm.so"),
            ("lib64/libminigbm_gralloc.so", "libminigbm_gralloc.so"),
            ("lib64/libminigbm_gralloc4_utils.so", "libminigbm_gralloc4_utils.so"),
            ("lib64/libc++.so", "libc++.so"),
            ("lib64/libdmabufheap.so", "libdmabufheap.so"),
            ("lib64/libgralloctypes.so", "libgralloctypes.so"),
            ("lib64/libbase.so", "libbase.so"),
            ("lib64/android.hardware.graphics.common-V7-ndk.so", "android.hardware.graphics.common-V7-ndk.so"),
            ("lib64/libui.so", "libui.so"),
            ("lib64/android.hardware.graphics.composer@2.1-resources.so", "android.hardware.graphics.composer@2.1-resources.so"),
            ("lib64/android.hardware.graphics.composer@2.2-resources.so", "android.hardware.graphics.composer@2.2-resources.so")
        ]

        let allCached = mappings.allSatisfy { item in
            fm.fileExists(atPath: cacheDir.appendingPathComponent(item.dstName).path)
        }
        if !allCached {
            let api361SystemImg = hostEnvironment
                .systemImageDirectory(for: .android16API361)
                .appendingPathComponent("system.img")
            let fsckErofsURL = URL(fileURLWithPath: "/opt/homebrew/bin/fsck.erofs")
            guard fm.fileExists(atPath: api361SystemImg.path),
                  fm.fileExists(atPath: fsckErofsURL.path),
                  superEditor.isAndroidSuperGPTImage(at: api361SystemImg) else {
                return nil
            }

            let extractDir = workDir.appendingPathComponent("minigbm_extract", isDirectory: true)
            let erofsOutDir = extractDir.appendingPathComponent("vendor_tree", isDirectory: true)
            try fm.createDirectory(at: extractDir, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: extractDir) }

            let layout = try superEditor.extractSuperPartitions(from: api361SystemImg, into: extractDir)
            guard let vendorPart = layout.partitions.first(where: { $0.name == "vendor" }) else {
                return nil
            }
            _ = try await executor.run(
                executableURL: fsckErofsURL,
                arguments: ["--extract=\(erofsOutDir.path)", vendorPart.fileURL.path],
                environment: [:],
                workingDirectory: nil
            )

            try fm.createDirectory(at: cacheDir, withIntermediateDirectories: true)
            for item in mappings {
                let src = erofsOutDir.appendingPathComponent(item.srcRel)
                let dst = cacheDir.appendingPathComponent(item.dstName)
                guard fm.fileExists(atPath: src.path) else {
                    return nil
                }
                try? fm.removeItem(at: dst)
                try fm.copyItem(at: src, to: dst)
            }
        }

        return CachedMinigbmStack(
            allocatorService: cacheDir.appendingPathComponent("android.hardware.graphics.allocator-service.minigbm"),
            composer3Service: cacheDir.appendingPathComponent("android.hardware.graphics.composer3-service.ranchu"),
            composer3V4Ndk: cacheDir.appendingPathComponent("android.hardware.graphics.composer3-V4-ndk.so"),
            drmCommonV1Ndk: cacheDir.appendingPathComponent("android.hardware.drm.common-V1-ndk.so"),
            libJsonCpp: cacheDir.appendingPathComponent("libjsoncpp.so"),
            libOpenglSystemCommon: cacheDir.appendingPathComponent("libOpenglSystemCommon.so"),
            libRenderControlEnc: cacheDir.appendingPathComponent("lib_renderControl_enc.so"),
            libGLESv1Enc: cacheDir.appendingPathComponent("libGLESv1_enc.so"),
            libGLESv2Enc: cacheDir.appendingPathComponent("libGLESv2_enc.so"),
            libOpenglCodecCommon: cacheDir.appendingPathComponent("libOpenglCodecCommon.so"),
            mapperMinigbm: cacheDir.appendingPathComponent("mapper.minigbm.so"),
            libMinigbmGralloc: cacheDir.appendingPathComponent("libminigbm_gralloc.so"),
            libMinigbmGralloc4Utils: cacheDir.appendingPathComponent("libminigbm_gralloc4_utils.so"),
            libCpp: cacheDir.appendingPathComponent("libc++.so"),
            libDmabufHeap: cacheDir.appendingPathComponent("libdmabufheap.so"),
            libGrallocTypes: cacheDir.appendingPathComponent("libgralloctypes.so"),
            libBase: cacheDir.appendingPathComponent("libbase.so"),
            libGraphicsCommonV7: cacheDir.appendingPathComponent("android.hardware.graphics.common-V7-ndk.so"),
            libUI: cacheDir.appendingPathComponent("libui.so"),
            composer21Resources: cacheDir.appendingPathComponent("android.hardware.graphics.composer@2.1-resources.so"),
            composer22Resources: cacheDir.appendingPathComponent("android.hardware.graphics.composer@2.2-resources.so")
        )
    }

    private func computeInputStamp(
        stockSystemImg: URL,
        payloadFiles: StealthPayloadFiles,
        profile: DeviceProfile,
        identity: DeviceIdentity,
        backend: HypervisorBackendKind
    ) throws -> String {
        var hasher = SHA256()
        hasher.update(data: Data(Self.bakerFormatVersion.utf8))
        hasher.update(data: Data(backend.rawValue.utf8))
        if backend == .customQemuHVF {
            hasher.update(data: Data(StealthRamdiskBuilder.buildCustomQemuUFSFstab().utf8))
            hasher.update(data: Data("ufs_minigbm_v35".utf8))
            let bridgeURL = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent("libgralloc_minigbm_bridge.so")
            if FileManager.default.fileExists(atPath: bridgeURL.path) {
                hasher.update(data: try Data(contentsOf: bridgeURL))
            }
            let compatURL = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent("libhw_compat.so")
            if FileManager.default.fileExists(atPath: compatURL.path) {
                hasher.update(data: try Data(contentsOf: compatURL))
            }
            for shimName in ["libsp_mali.so", "libsp_qti.so", "libsp.so"] {
                let sensorShimURL = hostEnvironment.guestNativeBinariesDirectory.appendingPathComponent(shimName)
                if FileManager.default.fileExists(atPath: sensorShimURL.path) {
                    hasher.update(data: try Data(contentsOf: sensorShimURL))
                }
            }
        }
        hasher.update(data: Data(profile.id.utf8))
        hasher.update(data: Data(identity.serialNumber.utf8))
        hasher.update(data: Data(identity.imei.utf8))
        hasher.update(data: Data(identity.bluetoothMACAddress.utf8))

        let stockAttrs = try FileManager.default.attributesOfItem(atPath: stockSystemImg.path)
        if let sz = stockAttrs[.size] as? NSNumber {
            hasher.update(data: Data("\(sz.uint64Value)".utf8))
        }

        for url in [
            payloadFiles.propsFile,
            payloadFiles.gpuSpoofFile,
            payloadFiles.telephonySpoofFile,
            payloadFiles.networkSpoofFile,
            payloadFiles.sensorSpoofFile,
            payloadFiles.featuresXMLFile
        ] {
            hasher.update(data: try Data(contentsOf: url))
        }

        let nativeDir = hostEnvironment.guestNativeBinariesDirectory
        let nativeFiles = [
            "libGLESv2_maddroid_proxy.so",
            "libEGL_maddroid_proxy.so",
            "libvulkan_maddroid_hal.so",
            "libmaddroid_sensors_proxy.so",
            "libmaddroid_ril_proxy.so",
            "maddroid-wifi-radios",
            "maddroid-wifi-router",
            "maddroid-wifi-ap",
            "maddroid-bt-vhci",
            "MadDroidRealPhoneOverlay.apk",
            "WifiResOverlay.apk"
        ]
        for fn in nativeFiles {
            let u = nativeDir.appendingPathComponent(fn)
            if FileManager.default.fileExists(atPath: u.path) {
                hasher.update(data: try Data(contentsOf: u))
            }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Deterministic Data & Binary Helpers

    private struct ParsedOfflineSensorBundle {
        let binaryReplacements: [(String, String)]
        let calibrationLines: [String]
    }

    private func parsePropsEnvFile(at url: URL) throws -> [String: String] {
        let raw = try String(contentsOf: url, encoding: .utf8)
        var props: [String: String] = [:]
        for line in raw.split(separator: "\n", omittingEmptySubsequences: true) {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq])
            let val = String(line[line.index(after: eq)...])
            if !key.isEmpty {
                props[key] = val
            }
        }
        return props
    }

    private func parseSensorSpoofTSV(at url: URL) throws -> ParsedOfflineSensorBundle {
        let raw = try String(contentsOf: url, encoding: .utf8)
        var replacements: [(String, String)] = []
        var calLines: [String] = []
        for rawLine in raw.split(separator: "\n", omittingEmptySubsequences: true) {
            let line = String(rawLine)
            if line.hasPrefix("#META\t") || line.hasPrefix("#CPU\t") {
                continue
            }
            if line.hasPrefix("#CAL\t") {
                let parts = line.split(separator: "\t", omittingEmptySubsequences: false)
                if parts.count >= 5 {
                    calLines.append("\(parts[1])|\(parts[2])|\(parts[3])|\(parts[4])")
                }
                continue
            }
            if let tab = line.firstIndex(of: "\t") {
                let k = String(line[..<tab])
                let v = String(line[line.index(after: tab)...])
                if !k.isEmpty {
                    replacements.append((k, v))
                }
            }
        }
        return ParsedOfflineSensorBundle(binaryReplacements: replacements, calibrationLines: calLines)
    }

    private func synchronizeBuildPropText(
        _ source: String,
        targetProps: [String: String],
        rilLibPath: String = "/vendor/lib64/libqti-ril-service2.so"
    ) -> String {
        let bannedTokens = [
            "sdk_gphone", "emulator64", "emu64a", "generic_arm64", "ranchu",
            "goldfish", "qemu", "virtio", "cuttlefish", "maddroid",
            "gsi_", "# gsi", " gsi ", "out/target/product/",
            "build/make/target/board/", "todo(b/", "tinyalsa.", "persist.sys.disable_rescue"
        ]
        var outLines: [String] = []
        for rawLine in source.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            let lower = line.lowercased()
            let hasBanned = bannedTokens.contains { lower.contains($0) }
            if line.isEmpty || line.hasPrefix("#") {
                if !hasBanned {
                    outLines.append(line)
                }
                continue
            }
            guard let eq = line.firstIndex(of: "="), eq != line.startIndex else {
                continue
            }
            let key = String(line[..<eq])
            if let replacement = targetProps[key] {
                if !replacement.isEmpty {
                    outLines.append("\(key)=\(replacement)")
                }
                continue
            }
            if key == "ro.build.characteristics" {
                outLines.append("ro.build.characteristics=phone")
                continue
            }
            if key == "vendor.rild.libpath" {
                outLines.append("vendor.rild.libpath=\(rilLibPath)")
                continue
            }
            if key == "ro.bionic.2nd_cpu_variant" && line.contains("=generic") {
                continue
            }
            if key == "ro.boot.vendor.overlay.theme" {
                outLines.append(line.replacingOccurrences(of: ";com.google.android.systemui.gxoverlay", with: ""))
                continue
            }
            if hasBanned {
                continue
            }
            outLines.append(line)
        }
        return outLines.joined(separator: "\n") + "\n"
    }

    private func buildEncodedGPUDriverDesc(gpuJSONURL: URL, outputURL: URL) throws {
        struct GPUPayload: Decodable {
            let glVendor: String
            let glRenderer: String
            let glVersion: String
            let glShadingLanguageVersion: String
            let eglVendor: String
            let vulkanVendorID: UInt32
            let vulkanDeviceID: UInt32
            let vulkanDriverVersion: UInt32
            let vulkanAPIVersion: UInt32
            let vulkanDeviceName: String
        }
        let payload = try JSONDecoder().decode(GPUPayload.self, from: Data(contentsOf: gpuJSONURL))
        var raw = Data(repeating: 0, count: 2200)
        writeUInt32LE(0x9A7C_5E31, into: &raw, at: 0)
        writeUInt32LE(3, into: &raw, at: 4)
        writeUInt32LE(payload.vulkanVendorID, into: &raw, at: 8)
        writeUInt32LE(payload.vulkanDeviceID, into: &raw, at: 12)
        writeUInt32LE(payload.vulkanDriverVersion, into: &raw, at: 16)
        writeUInt32LE(payload.vulkanAPIVersion, into: &raw, at: 20)
        writeCString(payload.glVendor, into: &raw, at: 24, capacity: 64)
        writeCString(payload.glRenderer, into: &raw, at: 88, capacity: 128)
        writeCString(payload.glVersion, into: &raw, at: 216, capacity: 160)
        writeCString(payload.glShadingLanguageVersion, into: &raw, at: 376, capacity: 96)
        writeCString(payload.eglVendor, into: &raw, at: 472, capacity: 64)
        writeCString(payload.vulkanDeviceName, into: &raw, at: 536, capacity: 128)

        let extraExtensions: String
        if payload.glVendor.contains("Qualcomm") {
            extraExtensions = [
                "GL_OES_EGL_image",
                "GL_OES_EGL_image_external",
                "GL_OES_depth24",
                "GL_OES_depth_texture",
                "GL_OES_element_index_uint",
                "GL_OES_fbo_render_mipmap",
                "GL_OES_get_program_binary",
                "GL_OES_packed_depth_stencil",
                "GL_OES_rgb8_rgba8",
                "GL_OES_standard_derivatives",
                "GL_OES_texture_3D",
                "GL_OES_texture_float",
                "GL_OES_texture_half_float",
                "GL_OES_texture_half_float_linear",
                "GL_OES_texture_npot",
                "GL_OES_vertex_array_object",
                "GL_OES_vertex_half_float",
                "GL_OES_compressed_ETC1_RGB8_texture",
                "GL_EXT_color_buffer_half_float",
                "GL_EXT_texture_filter_anisotropic",
                "GL_EXT_texture_format_BGRA8888",
                "GL_EXT_texture_type_2_10_10_10_REV",
                "GL_EXT_sRGB",
                "GL_EXT_sRGB_write_control",
                "GL_EXT_texture_sRGB_decode",
                "GL_EXT_texture_rg",
                "GL_EXT_shadow_samplers",
                "GL_EXT_discard_framebuffer",
                "GL_QCOM_tiled_rendering",
                "GL_QCOM_shader_framebuffer_fetch_noncoherent",
                "GL_QCOM_texture_foveated",
                "GL_QCOM_texture_foveated_subsampled_layout",
                "GL_QCOM_alpha_test",
                "GL_QCOM_writeonly_rendering",
                "GL_QCOM_perfmon_global_mode",
                "GL_QCOM_motion_estimation",
                "GL_QCOM_shading_rate",
                "GL_KHR_texture_compression_astc_ldr",
                "GL_KHR_texture_compression_astc_hdr",
                "GL_KHR_blend_equation_advanced"
            ].joined(separator: " ")
        } else if payload.glVendor.contains("ARM") {
            extraExtensions = [
                "GL_OES_depth24",
                "GL_OES_depth_texture",
                "GL_OES_element_index_uint",
                "GL_OES_fbo_render_mipmap",
                "GL_OES_packed_depth_stencil",
                "GL_OES_rgb8_rgba8",
                "GL_OES_standard_derivatives",
                "GL_OES_texture_float",
                "GL_OES_texture_half_float",
                "GL_OES_texture_half_float_linear",
                "GL_OES_texture_npot",
                "GL_OES_vertex_half_float",
                "GL_OES_compressed_ETC1_RGB8_texture",
                "GL_EXT_color_buffer_half_float",
                "GL_EXT_texture_filter_anisotropic",
                "GL_EXT_texture_format_BGRA8888",
                "GL_ARM_rgba8",
                "GL_ARM_mali_shader_binary",
                "GL_ARM_mali_program_binary",
                "GL_ARM_shader_framebuffer_fetch_depth_stencil",
                "GL_KHR_texture_compression_astc_ldr",
                "GL_KHR_texture_compression_astc_hdr"
            ].joined(separator: " ")
        } else {
            extraExtensions = ""
        }
        writeCString(extraExtensions, into: &raw, at: 664, capacity: 1536)

        let encoded = xorCodec(raw, seed: 0x6D2B_79F5)
        try encoded.write(to: outputURL, options: .atomic)
    }

    private func xorCodec(_ input: Data, seed: UInt32) -> Data {
        var out = input
        var state = seed
        for i in out.indices {
            state ^= state << 13
            state ^= state >> 17
            state ^= state << 5
            out[i] ^= UInt8((state >> 16) & 0xFF)
        }
        return out
    }

    private func patchEmbeddedBluetoothController(
        in binary: inout Data,
        macString: String,
        socVendor: SoCVendor
    ) throws {
        let hexParts = macString.split(separator: ":")
        guard hexParts.count == 6 else {
            throw MadDroidError.invalidConfiguration(field: "bluetoothMACAddress", reason: "Invalid MAC '\(macString)'")
        }
        var macBE: [UInt8] = []
        for part in hexParts {
            guard let byte = UInt8(part, radix: 16) else {
                throw MadDroidError.invalidConfiguration(field: "bluetoothMACAddress", reason: "Invalid hex byte '\(part)'")
            }
            macBE.append(byte)
        }
        let magic = Data([0xA5, 0x5A, 0x42, 0x54, 0x4E, 0x56, 0x02, 0x00])
        guard let range = binary.range(of: magic), range.lowerBound + 24 <= binary.count else {
            throw MadDroidError.invalidConfiguration(field: "bt_vhci_forwarder", reason: "Embedded BT v2 config slot not found")
        }
        let base = range.lowerBound
        binary[base + 8] = 1
        for i in 0..<6 {
            binary[base + 9 + i] = macBE[5 - i]
        }
        let hciVersion: UInt8 = 0x0C // Bluetooth 5.3
        let manufacturerID: UInt16
        let hciRevision: UInt16
        let lmpSubversion: UInt16
        switch socVendor {
        case .qualcomm:
            manufacturerID = 0x001D // Qualcomm Technologies International, Ltd. (WCN7850)
            hciRevision = 0x0214
            lmpSubversion = 0x0214
        case .mediaTek:
            manufacturerID = 0x0046 // MediaTek, Inc. (MT6639)
            hciRevision = 0x0102
            lmpSubversion = 0x0102
        case .samsungExynos, .googleTensor, .arm:
            manufacturerID = 0x000F // Broadcom Corporation (BCM4398/BCM4389)
            hciRevision = 0x0118
            lmpSubversion = 0x6218
        }
        binary[base + 15] = hciVersion
        binary[base + 16] = UInt8(manufacturerID & 0xFF)
        binary[base + 17] = UInt8((manufacturerID >> 8) & 0xFF)
        binary[base + 18] = UInt8(hciRevision & 0xFF)
        binary[base + 19] = UInt8((hciRevision >> 8) & 0xFF)
        binary[base + 20] = UInt8(lmpSubversion & 0xFF)
        binary[base + 21] = UInt8((lmpSubversion >> 8) & 0xFF)
    }

    private struct DisplayEDID {
        let pnp0: UInt8
        let pnp1: UInt8
        let name13: Data
    }

    private func deriveDisplayEDID(for profile: DeviceProfile) -> DisplayEDID {
        let pnp0: UInt8
        let pnp1: UInt8
        let prefix: String
        switch profile.manufacturer {
        case .samsung:
            pnp0 = 0x4C; pnp1 = 0x83; prefix = "SEC"
        case .sony:
            pnp0 = 0x4D; pnp1 = 0xD9; prefix = "SNY"
        case .google:
            pnp0 = 0x4C; pnp1 = 0x83; prefix = "GGL"
        case .xiaomi:
            pnp0 = 0x09; pnp1 = 0xE5; prefix = "XMI"
        case .onePlus:
            pnp0 = 0x09; pnp1 = 0xE5; prefix = "OPL"
        case .oppo:
            pnp0 = 0x09; pnp1 = 0xE5; prefix = "OPP"
        case .huawei:
            pnp0 = 0x09; pnp1 = 0xE5; prefix = "HWI"
        }
        var model = profile.modelCode
        if model.hasPrefix("SM-"), model.count > 3 {
            model = String(model.dropFirst(3))
        }
        var compact = ""
        for ch in model where ch.isLetter || ch.isNumber {
            compact.append(ch.uppercased())
            if compact.count == 5 { break }
        }
        while compact.count < 5 { compact.append("0") }
        let name = "\(prefix)_\(compact)_AM2"
        return DisplayEDID(pnp0: pnp0, pnp1: pnp1, name13: Data(name.utf8.prefix(13)))
    }

    private func patchDisplayEDID(in data: inout Data, edid: DisplayEDID) -> Bool {
        let magic = Data([0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00])
        let oldName = Data("EMU_display_0".utf8)
        var patched = false
        var searchStart = data.startIndex
        while searchStart + 128 <= data.endIndex,
              let magicRange = data.range(of: magic, in: searchStart..<data.endIndex) {
            let pos = magicRange.lowerBound
            guard pos + 128 <= data.endIndex else { break }
            if let nameRange = data.range(of: oldName, in: (pos + 54)..<(pos + 126)) {
                data[pos + 8] = edid.pnp0
                data[pos + 9] = edid.pnp1
                data[pos + 16] = 0x30
                data[pos + 17] = 0x21
                data.replaceSubrange(nameRange.lowerBound..<(nameRange.lowerBound + 13), with: edid.name13)
                var sum: UInt32 = 0
                for i in 0..<127 {
                    sum += UInt32(data[pos + i])
                }
                data[pos + 127] = UInt8((256 - (sum & 0xFF)) & 0xFF)
                patched = true
            }
            searchStart = pos + 8
        }
        // In Thermal HAL 1.0 getCoolingDevices() (0x10678..0x10680):
        //   ldur s0, [x29, #-0x10] (bc5f03a0)
        //   mov  x0, x22           (aa1603e0)
        //   str  x25, [sp, #0x10]  (f9000bf9) -> str x23, [sp, #0x10] (f9000bf7)
        // Sets vec.end = vec.begin so 1.0 getCoolingDevices() returns [] (Fan speed: []),
        // while 2.0 getCurrentCoolingDevices() still returns CoolingType::GPU (3).
        let oldFanVec = Data([
            0xA0, 0x03, 0x5F, 0xBC,
            0xE0, 0x03, 0x16, 0xAA,
            0xF9, 0x0B, 0x00, 0xF9
        ])
        let newFanVec = Data([
            0xA0, 0x03, 0x5F, 0xBC,
            0xE0, 0x03, 0x16, 0xAA,
            0xF7, 0x0B, 0x00, 0xF9
        ])
        var fc = data.startIndex
        while fc < data.endIndex, let r = data.range(of: oldFanVec, in: fc..<data.endIndex) {
            data.replaceSubrange(r, with: newFanVec)
            patched = true
            fc = r.upperBound
        }
        return patched
    }

    /// Replaces stock `prod/device/special/emulator/releasekey.x509.pem` inside `/system/etc/security/otacerts.zip`
    /// with a valid OEM-signed X.509 certificate stored cleanly as `releasekey.x509.pem`, backdated with a
    /// historical pre-build NotBefore date and AOSP `2009-01-01 00:00` ZIP entry mtime.
    private func buildCleanOEMOtaCertsZip(
        for profile: DeviceProfile,
        outputURL: URL,
        workDir: URL
    ) async throws -> OEMReleaseSigningMaterial? {
        let fm = FileManager.default
        let homebrewOpenSSL = [
            "/opt/homebrew/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl"
        ].first { fm.isExecutableFile(atPath: $0) }
        let opensslURL: URL
        let supportsExplicitDates: Bool
        if let brewPath = homebrewOpenSSL {
            opensslURL = URL(fileURLWithPath: brewPath)
            supportsExplicitDates = true
        } else {
            opensslURL = URL(fileURLWithPath: "/usr/bin/openssl")
            supportsExplicitDates = false
        }
        let zipURL = URL(fileURLWithPath: "/usr/bin/zip")
        let touchURL = URL(fileURLWithPath: "/usr/bin/touch")
        guard fm.isExecutableFile(atPath: opensslURL.path),
              fm.isExecutableFile(atPath: zipURL.path) else {
            return nil
        }
        let certDir = workDir.appendingPathComponent("otacerts_stage", isDirectory: true)
        try fm.createDirectory(at: certDir, withIntermediateDirectories: true)
        let keyURL = certDir.appendingPathComponent("releasekey.key")
        let pk8URL = certDir.appendingPathComponent("releasekey.pk8")
        let certURL = certDir.appendingPathComponent("releasekey.x509.pem")

        let subject: String
        switch profile.manufacturer {
        case .samsung:
            subject = "/C=KR/ST=Gyeonggi-do/L=Suwon/O=Samsung Electronics Co., Ltd./OU=Mobile/CN=Samsung Android Release Key"
        case .xiaomi:
            subject = "/C=CN/ST=Beijing/L=Beijing/O=Xiaomi Inc./OU=MIUI/CN=Xiaomi Release Key"
        case .sony:
            subject = "/C=JP/ST=Tokyo/L=Minato-ku/O=Sony Corporation/OU=Mobile/CN=Sony Android Release Key"
        case .google:
            subject = "/C=US/ST=California/L=Mountain View/O=Google LLC/OU=Android/CN=Android"
        case .onePlus:
            subject = "/C=CN/ST=Guangdong/L=Shenzhen/O=OnePlus Technology Co., Ltd./OU=Android/CN=OnePlus Release Key"
        case .oppo:
            subject = "/C=CN/ST=Guangdong/L=Dongguan/O=OPPO Mobile Telecommunications Corp., Ltd./OU=Android/CN=OPPO Release Key"
        case .huawei:
            subject = "/C=CN/ST=Guangdong/L=Shenzhen/O=Huawei Technologies Co., Ltd./OU=Android/CN=Huawei Release Key"
        }

        var opensslArgs = [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", keyURL.path,
            "-out", certURL.path,
            "-subj", subject
        ]
        if supportsExplicitDates {
            opensslArgs.append(contentsOf: [
                "-not_before", "20210915041827Z",
                "-not_after", "20490131041827Z"
            ])
        } else {
            opensslArgs.append(contentsOf: ["-days", "7300"])
        }

        let gen = try await executor.run(
            executableURL: opensslURL,
            arguments: opensslArgs,
            environment: [:],
            workingDirectory: certDir
        )
        guard gen.exitCode == 0, fm.fileExists(atPath: certURL.path) else {
            return nil
        }
        let pk8Conv = try await executor.run(
            executableURL: opensslURL,
            arguments: [
                "pkcs8", "-topk8", "-inform", "PEM", "-outform", "DER",
                "-nocrypt", "-in", keyURL.path, "-out", pk8URL.path
            ],
            environment: [:],
            workingDirectory: certDir
        )
        if fm.isExecutableFile(atPath: touchURL.path) {
            _ = try await executor.run(
                executableURL: touchURL,
                arguments: ["-t", "200901010000", certURL.path],
                environment: [:],
                workingDirectory: certDir
            )
        }
        if fm.fileExists(atPath: outputURL.path) {
            try fm.removeItem(at: outputURL)
        }
        let zipped = try await executor.run(
            executableURL: zipURL,
            arguments: ["-q", "-j", "-X", outputURL.path, certURL.path],
            environment: [:],
            workingDirectory: certDir
        )
        guard zipped.exitCode == 0, fm.fileExists(atPath: outputURL.path) else {
            return nil
        }
        guard pk8Conv.exitCode == 0, fm.fileExists(atPath: pk8URL.path) else {
            return nil
        }
        return OEMReleaseSigningMaterial(pk8KeyURL: pk8URL, certPEMURL: certURL)
    }

    /// Re-packages an APK with canonical AOSP `2009-01-01 00:00` ZIP entry timestamps, zipaligns it,
    /// and signs it using the profile's OEM release key (alias `CERT` -> `META-INF/CERT.RSA`) so its
    /// signing certificate matches `/system/etc/security/otacerts.zip` identically.
    private func resignAPKWithOEMReleaseKey(
        inputAPK: URL,
        outputAPK: URL,
        signing: OEMReleaseSigningMaterial,
        workDir: URL
    ) async throws -> Bool {
        let fm = FileManager.default
        let buildToolsRoot = hostEnvironment.androidSDKRoot.appendingPathComponent("build-tools", isDirectory: true)
        guard let versions = try? fm.contentsOfDirectory(atPath: buildToolsRoot.path) else {
            return false
        }
        let sortedVersions = versions.sorted { a, b in
            a.compare(b, options: .numeric) == .orderedDescending
        }
        var zipalignURL: URL?
        var apksignerURL: URL?
        for ver in sortedVersions {
            let dir = buildToolsRoot.appendingPathComponent(ver, isDirectory: true)
            let za = dir.appendingPathComponent("zipalign")
            let asig = dir.appendingPathComponent("apksigner")
            if fm.isExecutableFile(atPath: za.path), fm.isExecutableFile(atPath: asig.path) {
                zipalignURL = za
                apksignerURL = asig
                break
            }
        }
        guard let zipalign = zipalignURL, let apksigner = apksignerURL else {
            return false
        }
        let pythonURL = URL(fileURLWithPath: "/usr/bin/python3")
        guard fm.isExecutableFile(atPath: pythonURL.path) else {
            return false
        }

        let strippedURL = workDir.appendingPathComponent("rro_stripped.apk")
        let alignedURL = workDir.appendingPathComponent("rro_aligned.apk")
        let pyScript = """
        import sys, zipfile
        src, dst = sys.argv[1], sys.argv[2]
        with zipfile.ZipFile(src, 'r') as zin, zipfile.ZipFile(dst, 'w') as zout:
            for item in zin.infolist():
                if item.filename.startswith('META-INF/'):
                    continue
                data = zin.read(item.filename)
                ni = zipfile.ZipInfo(item.filename, date_time=(2009, 1, 1, 0, 0, 0))
                ni.compress_type = item.compress_type
                ni.external_attr = item.external_attr
                zout.writestr(ni, data, compress_type=item.compress_type)
        """
        let repack = try await executor.run(
            executableURL: pythonURL,
            arguments: ["-c", pyScript, inputAPK.path, strippedURL.path],
            environment: [:],
            workingDirectory: workDir
        )
        guard repack.exitCode == 0, fm.fileExists(atPath: strippedURL.path) else {
            return false
        }
        let aligned = try await executor.run(
            executableURL: zipalign,
            arguments: ["-p", "-f", "4", strippedURL.path, alignedURL.path],
            environment: [:],
            workingDirectory: workDir
        )
        guard aligned.exitCode == 0, fm.fileExists(atPath: alignedURL.path) else {
            return false
        }
        let signed = try await executor.run(
            executableURL: apksigner,
            arguments: [
                "sign",
                "--key", signing.pk8KeyURL.path,
                "--cert", signing.certPEMURL.path,
                "--v1-signer-name", "CERT",
                "--v1-signing-enabled", "true",
                "--v2-signing-enabled", "true",
                "--v3-signing-enabled", "true",
                "--out", outputAPK.path,
                alignedURL.path
            ],
            environment: [:],
            workingDirectory: workDir
        )
        return signed.exitCode == 0 && fm.fileExists(atPath: outputAPK.path)
    }

    /// Removes emulator/ranchu/goldfish/qemu `<file-name>` manifest entries from partition
    /// `NOTICE.xml.gz` archives while preserving all legitimate AOSP/Linux/Apache license blocks.
    private func cleanNoticeXmlGz(
        imageURL: URL,
        ext4Path: String,
        stageURL: URL,
        selinuxContext: String,
        mutator: Ext4OfflineMutator,
        ops: inout [Ext4BatchOperation]
    ) async throws {
        guard try await mutator.dumpFile(imageURL: imageURL, ext4Path: ext4Path, toHostURL: stageURL) else {
            return
        }
        let pythonURL = URL(fileURLWithPath: "/usr/bin/python3")
        guard FileManager.default.isExecutableFile(atPath: pythonURL.path) else {
            return
        }
        let pyFilter = """
        import gzip, sys
        path = sys.argv[1]
        banned = (
            'goldfish', 'ranchu', 'qemu', 'emulator', 'virtio_input',
            'cuttlefish', 'multidisplayprovider', 'emu_camera',
            '-service.mock', '-service.example', '-service.software',
            'pixel_fold', 'service-google',
            'libreference-ril', 'libgooglecamerahal', 'libgooglecamerahwl', 'libegl_angle',
            '_angle.so', 'libandroidemu', 'bt_vhci', 'mac80211_create_radios',
            'modem_simulator', 'service-sample', 'neuralnetworks_sample'
        )
        raw = gzip.open(path, 'rt', encoding='utf-8', errors='replace').read()
        out = []
        changed = False
        for line in raw.splitlines(True):
            low = line.lower()
            if '<file-name' in low and any(tok in low for tok in banned):
                changed = True
                continue
            out.append(line)
        if changed:
            with gzip.GzipFile(filename='', mode='wb', fileobj=open(path, 'wb'), mtime=0) as gz:
                gz.write(''.join(out).encode('utf-8'))
            sys.exit(0)
        sys.exit(2)
        """
        let res = try await executor.run(
            executableURL: pythonURL,
            arguments: ["-c", pyFilter, stageURL.path],
            environment: [:],
            workingDirectory: stageURL.deletingLastPathComponent()
        )
        if res.exitCode == 0 {
            ops.append(
                .writeFile(
                    hostURL: stageURL,
                    ext4Path: ext4Path,
                    uid: 0,
                    gid: 0,
                    modeOctal: "0644",
                    selinuxContext: selinuxContext
                )
            )
        }
    }

    /// Upgrades all 3 blocks in stock `emu_camera_front.json` to realistic 12MP flagship selfie optics
    /// (f/2.2, 2.75mm, 1/3.2" 4.48x3.36mm sensor, 4000x3000 array, [1.0, 4.0] zoom, 8MB JPEG, no LED flash).
    private func upgradeFrontCameraConfigJSON(_ raw: String) -> String {
        var out = raw
        let exactReplacements: [(String, String)] = [
            ("\"android.flash.info.available\": [\n   \"TRUE\"\n  ]", "\"android.flash.info.available\": [\n   \"FALSE\"\n  ]"),
            ("  \"android.flash.info.strengthMaximumLevel\": [\n  \"10\"\n ],\n  \"android.flash.info.strengthDefaultLevel\": [\n  \"3\"\n ],\n", ""),
            ("\"android.control.zoomRatioRange\": [\n   \"1.0\",\n   \"8.0\"\n  ]", "\"android.control.zoomRatioRange\": [\n   \"1.0\",\n   \"4.0\"\n  ]"),
            ("\"android.jpeg.maxSize\": [\n   \"3000000\"\n  ]", "\"android.jpeg.maxSize\": [\n   \"8388608\"\n  ]"),
            ("\"android.lens.info.availableApertures\": [\n   \"1.73000002\"\n  ]", "\"android.lens.info.availableApertures\": [\n   \"2.20000005\"\n  ]"),
            ("\"android.lens.info.availableApertures\": [\n   \"2.40000010\"\n  ]", "\"android.lens.info.availableApertures\": [\n   \"2.20000005\"\n  ]"),
            ("\"android.lens.info.availableFocalLengths\": [\n   \"4.38000011\"\n  ]", "\"android.lens.info.availableFocalLengths\": [\n   \"2.75000000\"\n  ]"),
            ("\"android.lens.info.availableFocalLengths\": [\n   \"5.84000015\"\n  ]", "\"android.lens.info.availableFocalLengths\": [\n   \"2.75000000\"\n  ]"),
            ("\"android.sensor.info.physicalSize\": [\n   \"5.64480019\",\n   \"4.23360014\"\n  ]", "\"android.sensor.info.physicalSize\": [\n   \"4.48000002\",\n   \"3.36000013\"\n  ]"),
            ("\"android.sensor.info.physicalSize\": [\n   \"4.65600014\",\n   \"3.49600005\"\n  ]", "\"android.sensor.info.physicalSize\": [\n   \"4.48000002\",\n   \"3.36000013\"\n  ]"),
            ("\"android.sensor.info.pixelArraySize\": [\n   \"1920\",\n   \"1440\"\n  ]", "\"android.sensor.info.pixelArraySize\": [\n   \"4000\",\n   \"3000\"\n  ]"),
            ("\"android.sensor.info.pixelArraySize\": [\n   \"2048\",\n   \"1536\"\n  ]", "\"android.sensor.info.pixelArraySize\": [\n   \"4000\",\n   \"3000\"\n  ]"),
            ("\"android.sensor.info.activeArraySize\": [\n   \"0\",\n   \"0\",\n   \"1920\",\n   \"1440\"\n  ]", "\"android.sensor.info.activeArraySize\": [\n   \"0\",\n   \"0\",\n   \"4000\",\n   \"3000\"\n  ]"),
            ("\"android.sensor.info.activeArraySize\": [\n   \"0\",\n   \"0\",\n   \"2048\",\n   \"1536\"\n  ]", "\"android.sensor.info.activeArraySize\": [\n   \"0\",\n   \"0\",\n   \"4000\",\n   \"3000\"\n  ]"),
            ("\"android.sensor.info.preCorrectionActiveArraySize\": [\n   \"0\",\n   \"0\",\n   \"1920\",\n   \"1440\"\n  ]", "\"android.sensor.info.preCorrectionActiveArraySize\": [\n   \"0\",\n   \"0\",\n   \"4000\",\n   \"3000\"\n  ]"),
            ("\"android.sensor.info.preCorrectionActiveArraySize\": [\n   \"0\",\n   \"0\",\n   \"2048\",\n   \"1536\"\n  ]", "\"android.sensor.info.preCorrectionActiveArraySize\": [\n   \"0\",\n   \"0\",\n   \"4000\",\n   \"3000\"\n  ]")
        ]
        for (oldText, newText) in exactReplacements {
            out = out.replacingOccurrences(of: oldText, with: newText)
        }

        // Convert stock 3-block logical multi-camera front config (which exposed bogus physicalIds "4","3"
        // and 48MP ultra-high-res on the selfie sensor) into a clean single-sensor 12MP selfie camera.
        let strictJSON = out.replacingOccurrences(
            of: ",\\s*([\\]\\}])",
            with: "$1",
            options: .regularExpression
        )
        if let rawData = strictJSON.data(using: .utf8),
           let parsed = try? JSONSerialization.jsonObject(with: rawData) as? [[String: Any]],
           var cam0 = parsed.first {
            let keysToDrop = cam0.keys.filter { key in
                key.contains("logicalMultiCamera")
                    || key.contains("MaximumResolution")
                    || key == "android.sensor.info.binningFactor"
                    || key.contains("DefaultPhysicalCamId")
                    || key.contains("hdrplus")
            }
            for key in keysToDrop {
                cam0.removeValue(forKey: key)
            }
            if let caps = cam0["android.request.availableCapabilities"] as? [String] {
                let dropCaps: Set<String> = [
                    "LOGICAL_MULTI_CAMERA",
                    "ULTRA_HIGH_RESOLUTION_SENSOR",
                    "REMOSAIC_REPROCESSING"
                ]
                cam0["android.request.availableCapabilities"] = caps.filter { !dropCaps.contains($0) }
            }
            if let charKeys = cam0["android.request.availableCharacteristicsKeys"] as? [String] {
                let dropKeyIDs: Set<String> = [
                    "1376256", "1376257",
                    "1703936", "1703937", "1703938",
                    "851988", "851989", "851990", "851991",
                    "983051", "983052", "983053", "983054",
                    "-2080374781"
                ]
                cam0["android.request.availableCharacteristicsKeys"] = charKeys.filter { !dropKeyIDs.contains($0) }
            }
            if let resKeys = cam0["android.request.availableResultKeys"] as? [String] {
                let dropResIDs: Set<String> = ["1703936", "1703937", "1703938", "-2080374781"]
                cam0["android.request.availableResultKeys"] = resKeys.filter { !dropResIDs.contains($0) }
            }
            if let reqKeys = cam0["android.request.availableRequestKeys"] as? [String] {
                let dropReqIDs: Set<String> = ["1703936", "1703937", "1703938", "-2080374781"]
                cam0["android.request.availableRequestKeys"] = reqKeys.filter { !dropReqIDs.contains($0) }
            }
            if let serialized = try? JSONSerialization.data(
                withJSONObject: [cam0],
                options: [.prettyPrinted, .sortedKeys]
            ),
               let cleanText = String(data: serialized, encoding: .utf8) {
                return cleanText + "\n"
            }
        }
        return out
    }

    /// Upgrades stock 2.58 MP emulator back camera metadata (`emu_camera_back.json`) to realistic
    /// smartphone wide-angle flagship optics (f/1.7, 6.3mm, OIS, 1/1.3" sensor, 16MB JPEG max, 12MP array).
    private func upgradeBackCameraConfigJSON(_ raw: String) -> String {
        var out = raw
        let exactReplacements: [(String, String)] = [
            ("\"android.jpeg.maxSize\": [\n  \"300000\"\n ]", "\"android.jpeg.maxSize\": [\n  \"16777216\"\n ]"),
            ("\"android.lens.info.availableApertures\": [\n  \"2.79999995\"\n ]", "\"android.lens.info.availableApertures\": [\n  \"1.70000005\"\n ]"),
            ("\"android.lens.info.availableFocalLengths\": [\n  \"3.29999995\"\n ]", "\"android.lens.info.availableFocalLengths\": [\n  \"6.30000019\"\n ]"),
            ("\"android.lens.info.availableOpticalStabilization\": [\n  \"0\"\n ]", "\"android.lens.info.availableOpticalStabilization\": [\n  \"0\",\n  \"1\"\n ]"),
            ("\"android.sensor.info.physicalSize\": [\n  \"3.20000005\",\n  \"2.40000010\"\n ]", "\"android.sensor.info.physicalSize\": [\n  \"9.80000019\",\n  \"7.35000038\"\n ]"),
            ("\"android.sensor.info.pixelArraySize\": [\n  \"1856\",\n  \"1392\"\n ]", "\"android.sensor.info.pixelArraySize\": [\n  \"4000\",\n  \"3000\"\n ]"),
            ("\"android.sensor.info.activeArraySize\": [\n  \"0\",\n  \"0\",\n  \"1856\",\n  \"1392\"\n ]", "\"android.sensor.info.activeArraySize\": [\n  \"0\",\n  \"0\",\n  \"4000\",\n  \"3000\"\n ]"),
            ("\"android.sensor.info.preCorrectionActiveArraySize\": [\n  \"0\",\n  \"0\",\n  \"1856\",\n  \"1392\"\n ]", "\"android.sensor.info.preCorrectionActiveArraySize\": [\n  \"0\",\n  \"0\",\n  \"4000\",\n  \"3000\"\n ]"),
            ("\"android.sensor.info.whiteLevel\": [\n  \"4000\"\n ]", "\"android.sensor.info.whiteLevel\": [\n  \"4095\"\n ]")
        ]
        for (oldText, newText) in exactReplacements {
            out = out.replacingOccurrences(of: oldText, with: newText)
        }
        return stripCameraKeyTokens(out, keyIDs: ["-2080374781"])
    }

    private func stripCameraKeyTokens(_ raw: String, keyIDs: [String]) -> String {
        var out = raw
        for keyID in keyIDs {
            let escaped = NSRegularExpression.escapedPattern(for: keyID)
            out = out.replacingOccurrences(
                of: ",\\s*\"\(escaped)\"",
                with: "",
                options: .regularExpression
            )
            out = out.replacingOccurrences(
                of: "\"\(escaped)\"\\s*,?",
                with: "",
                options: .regularExpression
            )
        }
        return out
    }

    /// Patches stock `android.hardware.thermal@2.0-service.mock` global CoolingDevice constructors
    /// from `CoolingType::FAN (0)` with `value=100` to `CoolingType::GPU (3)` with `value=0` so
    /// `HardwarePropertiesManagerService` never reports a cooling fan on smartphones (`Fan speed: []`).
    private func patchThermalMockCoolingTypeToGPU(in data: inout Data) -> Bool {
        // Exact ARM64 sequence in thermal_mock .init_array (0x13474..0x13478 & 0x134a8..0x134ac):
        //   mov x1, x21  (0xaa1503e1)
        //   str wzr,[x20](0xb900029f) -> patch to str w22,[x20] (0xb9000296, where w22 == 3 = CoolingType::GPU)
        let oldSeq = Data([0xE1, 0x03, 0x15, 0xAA, 0x9F, 0x02, 0x00, 0xB9])
        let newSeq = Data([0xE1, 0x03, 0x15, 0xAA, 0x96, 0x02, 0x00, 0xB9])
        var patched = false
        var cursor = data.startIndex
        while cursor < data.endIndex,
              let range = data.range(of: oldSeq, in: cursor..<data.endIndex) {
            data.replaceSubrange(range, with: newSeq)
            patched = true
            cursor = range.upperBound
        }
        // Reset hardcoded cooling value 100 (0x64) / 100.0f (0x42c80000) to 0 (unthrottled idle)
        let oldValInt = Data([0x88, 0x0C, 0x80, 0x52])    // mov w8, #0x64
        let oldValFlt = Data([0x08, 0x59, 0xA8, 0x52])    // mov w8, #0x42c80000
        let zeroVal = Data([0x08, 0x00, 0x80, 0x52])      // mov w8, #0x0
        for target in [oldValInt, oldValFlt] {
            var c = data.startIndex
            while c < data.endIndex, let r = data.range(of: target, in: c..<data.endIndex) {
                data.replaceSubrange(r, with: zeroVal)
                patched = true
                c = r.upperBound
            }
        }
        // In Thermal HAL 1.0 getCoolingDevices() (0x10678..0x10680):
        //   ldur s0, [x29, #-0x10] (bc5f03a0)
        //   mov  x0, x22           (aa1603e0)
        //   str  x25, [sp, #0x10]  (f9000bf9) -> str x23, [sp, #0x10] (f9000bf7)
        // Sets vec.end = vec.begin so 1.0 getCoolingDevices() returns [] (Fan speed: []),
        // while 2.0 getCurrentCoolingDevices() still returns CoolingType::GPU (3).
        let oldFanVec = Data([
            0xA0, 0x03, 0x5F, 0xBC,
            0xE0, 0x03, 0x16, 0xAA,
            0xF9, 0x0B, 0x00, 0xF9
        ])
        let newFanVec = Data([
            0xA0, 0x03, 0x5F, 0xBC,
            0xE0, 0x03, 0x16, 0xAA,
            0xF7, 0x0B, 0x00, 0xF9
        ])
        var fc = data.startIndex
        while fc < data.endIndex, let r = data.range(of: oldFanVec, in: fc..<data.endIndex) {
            data.replaceSubrange(r, with: newFanVec)
            patched = true
            fc = r.upperBound
        }
        return patched
    }

    private func deriveGNSSModelName(for vendor: SoCVendor) -> String {
        switch vendor {
        case .googleTensor:
            return "Broadcom BCM4778 GNSS"
        case .samsungExynos:
            return "Samsung Exynos S5300 GNSS"
        case .mediaTek:
            return "MediaTek MT6635 GNSS"
        case .qualcomm, .arm:
            return "Qualcomm IZat Gen9C GNSS"
        }
    }

    private func isELFBinary(_ data: Data) -> Bool {
        data.count >= 4
            && data[data.startIndex] == 0x7F
            && data[data.startIndex + 1] == 0x45
            && data[data.startIndex + 2] == 0x4C
            && data[data.startIndex + 3] == 0x46
    }

    /// Normalizes ELF64 LE Android vendor notes in-place so every staged shared object matches the target
    /// Android platform API level (zero NDK version/build-number payload and zero Android 16 pad_segment notes).
    private func normalizeAndroidELFNotes(at url: URL, targetAPILevel: UInt32) {
        guard var data = try? Data(contentsOf: url),
              data.count >= 64,
              data[0] == 0x7F, data[1] == 0x45, data[2] == 0x4C, data[3] == 0x46,
              data[4] == 2, data[5] == 1 else {
            return
        }

        func readU16(_ off: Int) -> UInt16 {
            UInt16(data[off]) | (UInt16(data[off + 1]) << 8)
        }
        func readU32(_ off: Int) -> UInt32 {
            UInt32(data[off])
                | (UInt32(data[off + 1]) << 8)
                | (UInt32(data[off + 2]) << 16)
                | (UInt32(data[off + 3]) << 24)
        }
        func readU64(_ off: Int) -> UInt64 {
            UInt64(readU32(off)) | (UInt64(readU32(off + 4)) << 32)
        }
        func writeU32(_ off: Int, _ val: UInt32) {
            data[off] = UInt8(val & 0xFF)
            data[off + 1] = UInt8((val >> 8) & 0xFF)
            data[off + 2] = UInt8((val >> 16) & 0xFF)
            data[off + 3] = UInt8((val >> 24) & 0xFF)
        }
        func writeU64(_ off: Int, _ val: UInt64) {
            writeU32(off, UInt32(val & 0xFFFF_FFFF))
            writeU32(off + 4, UInt32((val >> 32) & 0xFFFF_FFFF))
        }

        let phoff = Int(readU64(32))
        let shoff = Int(readU64(40))
        let phentsize = Int(readU16(54))
        let phnum = Int(readU16(56))
        let shentsize = Int(readU16(58))
        let shnum = Int(readU16(60))
        let shstrndx = Int(readU16(62))
        guard shoff > 0, shentsize >= 64, shnum > 0, shstrndx < shnum,
              shoff + shnum * shentsize <= data.count else {
            return
        }
        let shstrOff = Int(readU64(shoff + shstrndx * shentsize + 24))
        let shstrSize = Int(readU64(shoff + shstrndx * shentsize + 32))
        guard shstrOff > 0, shstrOff + shstrSize <= data.count else {
            return
        }

        func sectionName(at shIdx: Int) -> (name: String, nameFileOffset: Int) {
            let nameOff = Int(readU32(shoff + shIdx * shentsize))
            let start = shstrOff + nameOff
            guard nameOff < shstrSize, start < data.count else { return ("", 0) }
            var end = start
            while end < shstrOff + shstrSize && data[end] != 0 {
                end += 1
            }
            return (String(decoding: data[start..<end], as: UTF8.self), start)
        }

        var identIdx: Int?
        var padIdx: Int?
        var padNameOff = 0
        var buildIdIdx: Int?
        for idx in 0..<shnum {
            let (name, nOff) = sectionName(at: idx)
            if name == ".note.android.ident" {
                identIdx = idx
            } else if name == ".note.android.pad_segment" {
                padIdx = idx
                padNameOff = nOff
            } else if name == ".note.gnu.build-id" {
                buildIdIdx = idx
            }
        }

        var modified = false
        var shouldRemovePadSegment = false

        // 1. Normalize .note.android.ident to pure platform NT_VERSION (descsz=4, api=targetAPILevel, zero NDK tag)
        //    and compact .note.gnu.build-id right behind it so PT_NOTE has zero zero-filled gaps.
        if let idx = identIdx {
            let shBase = shoff + idx * shentsize
            let secOff = Int(readU64(shBase + 24))
            let secAddr = readU64(shBase + 16)
            let secSize = Int(readU64(shBase + 32))
            if secOff > 0 && secSize >= 0x18 && secOff + secSize <= data.count {
                let namesz = readU32(secOff)
                let noteType = readU32(secOff + 8)
                if namesz == 8 && noteType == 1 &&
                   data[secOff + 12] == 0x41 && data[secOff + 13] == 0x6E && data[secOff + 14] == 0x64 {
                    writeU32(secOff + 4, 4) // descsz = 4 (platform build format, zero NDK string)
                    writeU32(secOff + 20, targetAPILevel)
                    if secSize > 0x18 {
                        let shrinkDelta = secSize - 0x18
                        let compactEndOff = secOff + 0x18
                        let compactEndAddr = secAddr + 0x18
                        var slidBuildId = false
                        if let bIdx = buildIdIdx {
                            let bidSh = shoff + bIdx * shentsize
                            let bidOff = Int(readU64(bidSh + 24))
                            let bidSize = Int(readU64(bidSh + 32))
                            if bidOff == secOff + secSize && bidSize > 0 && bidOff + bidSize <= data.count {
                                let bidBytes = Data(data[bidOff..<(bidOff + bidSize)])
                                data.replaceSubrange(compactEndOff..<(compactEndOff + bidSize), with: bidBytes)
                                for b in (compactEndOff + bidSize)..<(bidOff + bidSize) {
                                    data[b] = 0
                                }
                                writeU64(bidSh + 16, compactEndAddr)
                                writeU64(bidSh + 24, UInt64(compactEndOff))
                                slidBuildId = true
                            }
                        }
                        if !slidBuildId {
                            for b in compactEndOff..<(secOff + secSize) {
                                data[b] = 0
                            }
                        }
                        writeU64(shBase + 32, 0x18)
                        if phoff > 0 && phentsize >= 56 && phoff + phnum * phentsize <= data.count {
                            for p in 0..<phnum {
                                let pBase = phoff + p * phentsize
                                if readU32(pBase) == 4 { // PT_NOTE
                                    let pOff = Int(readU64(pBase + 8))
                                    let pFilesz = Int(readU64(pBase + 32))
                                    if pOff == secOff && pFilesz >= secSize {
                                        let newSize = UInt64(pFilesz - shrinkDelta)
                                        writeU64(pBase + 32, newSize)
                                        writeU64(pBase + 40, newSize)
                                    }
                                }
                            }
                        }
                    }
                    modified = true
                }
            }
        }

        // 2. Compact out Android 16 .note.android.pad_segment inside PT_NOTE and strip the section header
        //    via llvm-objcopy so readelf -n/-S matches stock Android 14 with zero synthetic sections.
        if let pIdx = padIdx, let bIdx = buildIdIdx {
            let padSh = shoff + pIdx * shentsize
            let bidSh = shoff + bIdx * shentsize
            let padOff = Int(readU64(padSh + 24))
            let padAddr = readU64(padSh + 16)
            let padSize = Int(readU64(padSh + 32))
            let bidOff = Int(readU64(bidSh + 24))
            let bidSize = Int(readU64(bidSh + 32))
            if padOff > 0 && padSize > 0 && bidOff == padOff + padSize && bidSize > 0 &&
               bidOff + bidSize <= data.count {
                let bidBytes = Data(data[bidOff..<(bidOff + bidSize)])
                data.replaceSubrange(padOff..<(padOff + bidSize), with: bidBytes)
                for b in (padOff + bidSize)..<(bidOff + bidSize) {
                    data[b] = 0
                }
                writeU64(bidSh + 16, padAddr)
                writeU64(bidSh + 24, UInt64(padOff))
                writeU32(padSh + 4, 1) // SHT_PROGBITS (non-ALLOC so llvm-objcopy removes cleanly)
                writeU64(padSh + 8, 0)
                writeU64(padSh + 16, 0)
                writeU64(padSh + 32, 0)
                if phoff > 0 && phentsize >= 56 && phoff + phnum * phentsize <= data.count {
                    for p in 0..<phnum {
                        let pBase = phoff + p * phentsize
                        if readU32(pBase) == 4 { // PT_NOTE
                            let pOff = Int(readU64(pBase + 8))
                            let pFilesz = Int(readU64(pBase + 32))
                            if pOff <= padOff && pOff + pFilesz == bidOff + bidSize {
                                let newSize = UInt64(pFilesz - padSize)
                                writeU64(pBase + 32, newSize)
                                writeU64(pBase + 40, newSize)
                            }
                        }
                    }
                }
                shouldRemovePadSegment = true
                modified = true
            }
        }
        _ = padNameOff

        if modified {
            try? data.write(to: url, options: .atomic)
        }
        if shouldRemovePadSegment {
            let objcopyURL = hostEnvironment.ndkRoot
                .appendingPathComponent("toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-objcopy")
            if FileManager.default.isExecutableFile(atPath: objcopyURL.path) {
                let process = Process()
                process.executableURL = objcopyURL
                process.arguments = ["--remove-section=.note.android.pad_segment", url.path]
                process.standardOutput = Pipe()
                process.standardError = Pipe()
                do {
                    try process.run()
                    process.waitUntilExit()
                } catch {
                    // Best-effort section removal after PT_NOTE compaction.
                }
            }
        }
    }

    private func removeGnuDebugData(at url: URL) {
        let objcopyURL = hostEnvironment.ndkRoot
            .appendingPathComponent("toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-objcopy")
        guard FileManager.default.isExecutableFile(atPath: objcopyURL.path) else {
            return
        }
        let process = Process()
        process.executableURL = objcopyURL
        process.arguments = ["--remove-section=.gnu_debugdata", url.path]
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return
        }
    }

    private func patchAndScrubELF(
        inFileAt url: URL,
        wholeFileReplacements: [(String, String)],
        rodataReplacements: [(String, String)],
        rodataSubstrings: [(String, String)] = [],
        isMali: Bool = false,
        extraSymbolTokens: [(String, String)] = []
    ) throws {
        var data = try Data(contentsOf: url)
        var changed = applyNullTerminatedReplacements(in: &data, replacements: wholeFileReplacements)
        let tokens = ELF64DynamicSymbolScrubber.symbolTokens(isMali: isMali) + extraSymbolTokens
        if elfScrubber.scrub(in: &data, tokens: tokens).modified {
            changed = true
        }
        if !rodataReplacements.isEmpty && elfScrubber.scrubRodataStrings(in: &data, replacements: rodataReplacements) {
            changed = true
        }
        if !rodataSubstrings.isEmpty && elfScrubber.scrubRodataSubstrings(in: &data, equalLengthReplacements: rodataSubstrings) {
            changed = true
        }
        if changed {
            try data.write(to: url, options: .atomic)
        }
    }

    private func patchNullTerminatedStrings(
        inFileAt url: URL,
        replacements: [(String, String)]
    ) throws {
        var data = try Data(contentsOf: url)
        if applyNullTerminatedReplacements(in: &data, replacements: replacements) {
            try data.write(to: url, options: .atomic)
        }
    }

    private func applyNullTerminatedReplacements(
        in data: inout Data,
        replacements: [(String, String)]
    ) -> Bool {
        var anyChanged = false
        for (oldStr, newStr) in replacements {
            let oldBytes = Data(oldStr.utf8) + Data([0])
            let newRaw = Data(newStr.utf8)
            guard !oldStr.isEmpty, newRaw.count <= oldStr.utf8.count else { continue }
            var padded = newRaw
            padded.append(Data(repeating: 0, count: oldBytes.count - newRaw.count))

            var cursor = data.startIndex
            while cursor < data.endIndex,
                  let range = data.range(of: oldBytes, in: cursor..<data.endIndex) {
                data.replaceSubrange(range, with: padded)
                anyChanged = true
                cursor = range.upperBound
            }
        }
        return anyChanged
    }

    private func filterExt4TextFile(
        imageURL: URL,
        ext4Path: String,
        stageURL: URL,
        dropSubstrings: [String],
        replacements: [(String, String)],
        selinuxContext: String,
        mutator: Ext4OfflineMutator,
        ops: inout [Ext4BatchOperation]
    ) async throws {
        guard try await mutator.dumpFile(imageURL: imageURL, ext4Path: ext4Path, toHostURL: stageURL) else {
            return
        }
        let raw = try String(contentsOf: stageURL, encoding: .utf8)
        let filtered = applyTextFilter(raw, dropSubstrings: dropSubstrings, replacements: replacements)
        try Data(filtered.utf8).write(to: stageURL, options: .atomic)
        ops.append(.writeFile(hostURL: stageURL, ext4Path: ext4Path, uid: 0, gid: 0, modeOctal: "0644", selinuxContext: selinuxContext))
    }

    private func applyTextFilter(
        _ source: String,
        dropSubstrings: [String],
        replacements: [(String, String)]
    ) -> String {
        var outLines: [String] = []
        for rawLine in source.split(separator: "\n", omittingEmptySubsequences: false) {
            var line = String(rawLine)
            if dropSubstrings.contains(where: { line.contains($0) }) {
                continue
            }
            for (from, to) in replacements {
                line = line.replacingOccurrences(of: from, with: to)
            }
            outLines.append(line)
        }
        return outLines.joined(separator: "\n") + "\n"
    }

    private func filterMediaCodecsXML(_ source: String) -> String {
        var outLines: [String] = []
        var skipping = false
        for rawLine in source.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            if skipping {
                if line.contains("</MediaCodec>") { skipping = false }
                continue
            }
            if line.contains("<MediaCodec") && (line.contains("goldfish") || line.contains("OMX.foo.bar")) {
                if !line.contains("/>") && !line.contains("</MediaCodec>") { skipping = true }
                continue
            }
            if line.contains("media_codecs_c2_goldfish")
                || line.contains("media_codecs_google_tv")
                || line.contains("goldfish") {
                continue
            }
            outLines.append(line)
        }
        return outLines.joined(separator: "\n") + "\n"
    }

    private func stripXMLComments(_ source: String) -> String {
        var outLines: [String] = []
        var inComment = false
        for rawLine in source.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            if !inComment && line.contains("<!--") {
                if !line.contains("-->") { inComment = true }
                continue
            }
            if inComment {
                if line.contains("-->") { inComment = false }
                continue
            }
            outLines.append(line)
        }
        return outLines.joined(separator: "\n") + "\n"
    }

    private func neutralizeVintfFilename(_ name: String, halTag: String) -> String {
        let subs: [(String, String)] = [
            ("impl.ranchu", "impl.\(halTag)"),
            ("service.ranchu", "service.\(halTag)"),
            ("service-mock", "service-\(halTag)"),
            ("service.mock", "service.\(halTag)"),
            ("service.software", "service.\(halTag)"),
            ("service.example", "service.\(halTag)"),
            ("service-sample", "service-\(halTag)"),
            ("goldfish", halTag),
            ("ranchu", halTag)
        ]
        var out = name
        for (k, v) in subs {
            out = out.replacingOccurrences(of: k, with: v)
        }
        return out
    }

    private func neutralizeProductPermissionName(_ name: String, halTag: String) -> String {
        let subs: [(String, String)] = [
            ("goldfish", halTag),
            ("ranchu", halTag),
            ("qemu", halTag),
            ("sdk-google", "oem-google"),
            ("emulator", "oem")
        ]
        var out = name
        for (k, v) in subs {
            out = out.replacingOccurrences(of: k, with: v)
        }
        return out
    }

    private func permissionDigits(from modeOctal: String, fallback: String) -> String {
        if modeOctal.count >= 4 {
            return String(modeOctal.suffix(4))
        }
        return fallback
    }

    private func writeUInt32LE(_ value: UInt32, into data: inout Data, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
        data[offset + 2] = UInt8((value >> 16) & 0xFF)
        data[offset + 3] = UInt8((value >> 24) & 0xFF)
    }

    private func writeCString(_ string: String, into data: inout Data, at offset: Int, capacity: Int) {
        let utf8 = Data(string.utf8.prefix(max(0, capacity - 1)))
        data.replaceSubrange(offset..<(offset + utf8.count), with: utf8)
        data[offset + utf8.count] = 0
    }

    private static func vendorLibSonameRenames(for driverFamily: String, shortTag: String = "qti") -> [(String, String)] {
        if driverFamily == "mali" {
            return [
                ("libGoldfishProfiler.so", "libarm_gpu_profiler.so"),
                ("libandroidemu.so", "libarm_hw_sys.so"),
                ("libOpenglSystemCommon.so", "libmali_gpu_syscommon.so"),
                ("libOpenglCodecCommon.so", "libmali_csf_cmdqueue.so"),
                ("lib_renderControl_enc.so", "libmali_gpu_renderctl.so"),
                ("libGLESv2_enc.so", "libmali_gles2.so"),
                ("libGLESv1_enc.so", "libmali_gles1.so"),
                ("libvulkan_enc.so", "libmali_vkhal.so"),
                ("libcuttlefish-ril-2.so", "lib\(shortTag)-ril-service2.so"),
                ("libcuttlefish-ril-_.so", "lib\(shortTag)-ril-hw_impl_.so"),
                ("libcuttlefish_fs.so", "lib\(shortTag)_fs_helper.so"),
                ("libcuttlefish_utils.so", "lib\(shortTag)_sys_util_lib.so"),
                ("libcuttlefish_device_config.so", "lib\(shortTag)_device_hw_config_lib.so"),
                ("libcuttlefish_device_config_proto.so", "lib\(shortTag)_device_hw_config_proto_lib.so"),
                ("android.hardware.audio@7.1-impl.ranchu.so", "android.hardware.audio@7.1-impl.so"),
                ("android.hardware.audio.legacy@7.1-impl.ranchu.so", "android.hardware.audio.legacy@7.1-impl.so"),
                ("android.hardware.graphics.mapper@3.0-impl-ranchu.so", "android.hardware.graphics.mapper@3.0-impl.so")
            ]
        }
        return [
            ("libGoldfishProfiler.so", "lib\(shortTag)_gpu_profiler.so"),
            ("libandroidemu.so", "lib\(shortTag)_hw_sys.so"),
            ("libOpenglSystemCommon.so", "libadreno_sys_common0.so"),
            ("libOpenglCodecCommon.so", "libadreno_cmd_common.so"),
            ("lib_renderControl_enc.so", "libadreno_render_ctrl.so"),
            ("libGLESv2_enc.so", "libadreno_gl2.so"),
            ("libGLESv1_enc.so", "libadreno_gl1.so"),
            ("libvulkan_enc.so", "libadreno_vk0.so"),
            ("libcuttlefish-ril-2.so", "lib\(shortTag)-ril-service2.so"),
            ("libcuttlefish-ril-_.so", "lib\(shortTag)-ril-hw_impl_.so"),
            ("libcuttlefish_fs.so", "lib\(shortTag)_fs_helper.so"),
            ("libcuttlefish_utils.so", "lib\(shortTag)_sys_util_lib.so"),
            ("libcuttlefish_device_config.so", "lib\(shortTag)_device_hw_config_lib.so"),
            ("libcuttlefish_device_config_proto.so", "lib\(shortTag)_device_hw_config_proto_lib.so"),
            ("android.hardware.audio@7.1-impl.ranchu.so", "android.hardware.audio@7.1-impl.so"),
            ("android.hardware.audio.legacy@7.1-impl.ranchu.so", "android.hardware.audio.legacy@7.1-impl.so"),
            ("android.hardware.graphics.mapper@3.0-impl-ranchu.so", "android.hardware.graphics.mapper@3.0-impl.so")
        ]
    }

    private static let pipePathMappings: [(String, String)] = [
        ("/dev/goldfish_pipe_dprctd", "/dev/kgsl-3d0"),
        ("/dev/goldfish_pipe", "/dev/kgsl-3d0"),
        ("/dev/goldfish_sync", "/dev/kgsl-sync"),
        ("/dev/goldfish_address_space", "/dev/kgsl-iommu")
    ]

    private static func maliAdaptPair(_ pair: (String, String)) -> (String, String) {
        let dst = pair.1
            .replacingOccurrences(of: "vendor/qcom/proprietary/adreno-gsl", with: "vendor/arm/proprietary/mali_csf_hw")
            .replacingOccurrences(of: "vendor/qcom/proprietary/adreno", with: "vendor/arm/proprietary/mali_g7")
            .replacingOccurrences(of: "QtiKgsl", with: "ArmMali")
            .replacingOccurrences(of: "QtiGralloc", with: "ArmGralloc")
            .replacingOccurrences(of: "qtiGl", with: "armGl")
            .replacingOccurrences(of: "qti.vk", with: "arm.vk")
            .replacingOccurrences(of: "AdrenoGsl", with: "ArmMaliHw")
            .replacingOccurrences(of: "Adreno", with: "ArmGpu")
            .replacingOccurrences(of: "adreno", with: "armgpu")
            .replacingOccurrences(of: "Adren", with: "ArmGp")
            .replacingOccurrences(of: "adren", with: "armgp")
            .replacingOccurrences(of: "KGSL", with: "MALI")
            .replacingOccurrences(of: "Kgsl", with: "Mali")
            .replacingOccurrences(of: "kgsl", with: "mali")
            .replacingOccurrences(of: "qcom", with: "arm0")
            .replacingOccurrences(of: "QCOM", with: "ARM0")
            .replacingOccurrences(of: "qti_hal", with: "arm_hal")
        return (pair.0, dst)
    }

    private static func openglLogTagReplacements(isMali: Bool) -> [(String, String)] {
        isMali ? openglLogTagReplacements.map(maliAdaptPair) : openglLogTagReplacements
    }

    private static func gpuRodataScrubReplacements(isMali: Bool) -> [(String, String)] {
        isMali ? gpuRodataScrubReplacements.map(maliAdaptPair) : gpuRodataScrubReplacements
    }

    private static func gpuRodataSubstringReplacements(isMali: Bool) -> [(String, String)] {
        isMali ? gpuRodataSubstringReplacements.map(maliAdaptPair) : gpuRodataSubstringReplacements
    }

    private static let openglLogTagReplacements: [(String, String)] = [
        ("HostConnection", "AdrenoGslConn"),
        ("EGL_emulation", "Adreno-EGL"),
        ("goldfish-address-space", "kgsl-iommu-alloc-pool"),
        ("%s:%d: both vsock and goldfish_pipe paths failed", "%s:%d: kgsl-3d0 hardware context init failed"),
        ("Failed to connect to host (QemuPipeStream)\n", "Failed to open kgsl hardware channel (gsl)\n"),
        ("Failed to connect to host (VirtioGpu)\n", "Failed to open kgsl hardware channel\n"),
        ("Failed to connect to host (TcpStream)\n", "Failed to open kgsl hardware socket\n"),
        ("Failed to connect to host (QemuPipeStream)", "Failed to open kgsl hardware channel (gsl)"),
        ("Failed to connect to host (VirtioGpu)", "Failed to open kgsl hardware channel"),
        ("Failed to connect to host (TcpStream)", "Failed to open kgsl hardware socket"),
        ("Failed to create AddressSpaceStream for host connection", "Failed to create Adreno IommuStream for gsl connection"),
        ("device/generic/goldfish-opengl/system/OpenglSystemCommon/AddressSpaceStream.cpp",
         "vendor/qcom/proprietary/adreno-gsl/system/AdrenoGslCommon/IommuStream.cpp"),
        ("VirtioGpuPipeStream: DRM_IOCTL_VIRTGPU_WAIT failed with %d (%s)",
         "AdrenoGslPipeStream: DRM_IOCTL_KGSL_WAIT failed with %d (%s)"),
        ("VirtioGpuPipeStream::writeFully failed: premature EOF",
         "AdrenoGslPipeStream::writeFully failed: premature EOF"),
        ("GoldfishMapper", "QtiGrallocMap"),
        ("GoldfishAddressSpaceHostMemoryAllocator failed to open",
         "KgslIommuDeviceHardwareMemoryAllocState failed to open"),
        ("GoldfishAddressSpaceBlockProvider", "KgslIommuMemoryBlockAllocProvider")
    ]

    /// Safe `.rodata`-only string replacements for vendor GPU shared libraries (strictly excluding
    /// wire-protocol identifiers such as `pipe:GLProcessPipe`, `pipe:opengles`, and `VK_GOOGLE_gfxstream`).
    private static let gpuRodataScrubReplacements: [(String, String)] = [
        ("device/generic/goldfish-opengl/system/GLESv1_enc/GLEncoder.cpp",
         "vendor/qcom/proprietary/adreno/system/GLESv1_gsl/GLEncoder.cpp"),
        ("device/generic/goldfish-opengl/system/GLESv2_enc/GL2Encoder.cpp",
         "vendor/qcom/proprietary/adreno/system/GLESv2_gsl/GL2Encoder.cpp"),
        ("device/generic/goldfish-opengl/system/vulkan_enc/VkEncoder.cpp",
         "vendor/qcom/proprietary/adreno/system/vulkan_gsl/VkEncoder.cpp"),
        ("device/generic/goldfish-opengl/system/profiler/perfetto.h",
         "vendor/qcom/proprietary/adreno/system/profiler/perfetto.h"),
        ("device/generic/goldfish-opengl/system/profiler/profiler.cpp",
         "vendor/qcom/proprietary/adreno/system/profiler/profiler.cpp"),
        ("device/generic/goldfish-opengl/system/profiler/perfetto.cpp",
         "vendor/qcom/proprietary/adreno/system/profiler/perfetto.cpp"),
        ("%s: failed to connect to opengles pipe",
         "%s: failed to open kgsl hardware chan"),
        ("VirtioGpuPipeStream::writeFully failed: %s, lethal error, exiting.\n",
         "AdrenoGslPipeStream::writeFully failed: %s, lethal error, exiting.\n"),
        ("VirtioGpuPipeStream::writeFully failed, buf=NULL, len %zu, lethal error, exiting",
         "AdrenoGslPipeStream::writeFully failed, buf=NULL, len %zu, lethal error, exiting"),
        ("QemuPipeStream::commitBufferAndReadFully failed, userReadBuf=NULL, totalReadSize %zu, lethal error, exiting.",
         "KgslChanStream::commitBufferAndReadFully failed, userReadBuf=NULL, totalReadSize %zu, lethal error, exiting."),
        ("VirtioGpuPipeStream::read failed, buf=NULL",
         "AdrenoGslPipeStream::read failed, buf=NULL"),
        ("VirtioGpuPipeStream: failed with errno %d (%s)\n",
         "AdrenoGslPipeStream: failed with errno %d (%s)\n"),
        ("goldfish_address_space_ping", "kgsl_iommu_addrspace_ping"),
        ("goldfish_address_space_map", "kgsl_iommu_addrspace_map"),
        ("goldfish_dma_create_region", "kgsl_dma_create_region_buf"),
        ("qemu_pipe_open_ns", "kgsl_chan_open_ns"),
        ("qemu_pipe_open", "kgsl_chan_open"),
        ("goldfish_vulkan", "adreno_vulkan"),
        ("GoldfishMapper", "QtiGrallocMap"),
        ("Failed to get renderControl encoder instance", "Failed to get adreno gsl hw command instance"),
        ("egl: Failed to get renderControl encoder context\n", "egl: Failed to get adreno gsl hw command context\n"),
        ("vulkan: Failed to get renderControl encoder context\n", "vulkan: Failed to get adreno gsl hw command context\n"),
        ("QemuPipeStream::read failed, buf=NULL", "KgslChanStream::read failed, buf=NULL"),
        ("VirtioGpuPipeStream::readFully failed", "AdrenoGslPipeStream::readFully failed"),
        ("DRM_IOCTL_VIRTGPU_GET_CAPS failed with %s", "KGSL_IOCTL_GETPROPERTY_CAPS fail with %s"),
        ("DRM_IOCTL_VIRTGPU_RESOURCE_CREATE failed with %s", "KGSL_IOCTL_GPUMEM_ALLOC_CREATE failed with %s"),
        ("%s: DRM_IOCTL_VIRTGPU_RESOURCE_CREATE failed with %s (%d)\n", "%s: KGSL_IOCTL_GPUMEM_ALLOC_CREATE failed with %s (%d)\n"),
        ("%s: DRM_IOCTL_VIRTGPU_RESOURCE_INFO failed: %s (errno %d)\n", "%s: KGSL_IOCTL_GPUMEM_ALLOC_INFO failed: %s (errno %d)\n"),
        ("DRM_IOCTL_VIRTGPU_WAIT failed with EBUSY for %d times.", "KGSL_IOCTL_TIMESTAMP_WAIT fail EBUSY for %d times."),
        ("DRM_IOCTL_VIRTGPU_EXECBUFFER failed: %s", "KGSL_IOCTL_GPU_COMMAND_EXEC fail: %s"),
        ("DRM_IOCTL_VIRTGPU_MAP failed: %s", "KGSL_IOCTL_GPUMEM_MAP failed: %s"),
        ("DRM_IOCTL_VIRTGPU_RESOURCE_INFO failed: %s", "KGSL_IOCTL_GPUMEM_ALLOC_INFO failed: %s"),
        ("DRM_VIRTGPU_RESOURCE_CREATE_BLOB failed with %s", "KGSL_GPUMEM_ALLOC_BLOB_CREATE failed with %s"),
        ("DRM_IOCTL_VIRTGPU_CONTEXT_INIT failed with %s, continuing without context...", "KGSL_IOCTL_DRAWCTXT_CREATE failed with %s, continuing without context..."),
        ("DRM_IOCTL_GEM_CLOSE failed with : [%s, blobHandle %u, resourceHandle: %u]", "KGSL_IOCTL_MEM_FREE failed with : [%s, allocDesc  %u, memObjHandle:   %u]"),
        ("GLESv2_emulation", "Adreno_GLESv2_HW"),
        ("virtgpu backend not enabling %s", "kgslgpu backend not enabling %s"),
        ("%s:%d open_verbose_vsock(kVsockPingPort) is expected to fail, but it succeeded, fd=%d", "%s:%d kgsl_chan_probe(kGslDiagPort) is expected to fail, but it succeeded, fd=%d"),
        ("open_verbose_vsock", "kgsl_chan_probe_io"),
        ("vsock_ping", "gsl_c_ping"),
        ("glCreateShaderProgramvAEMU: GL communication error, please report this issue to b.android.com.\n", "glCreateShaderProgramv: GL command buffer error, retrying GPU ring submission.\n"),
        ("glBufferDataSyncAEMU: GL communication error, please report this issue to b.android.com.\n", "glBufferDataSync: GL command buffer error, retrying GPU ring submission.\n"),
        ("emulator: ", "qti_hal:  ")
    ]

    /// Strictly equal-length `.rodata` diagnostic substring replacements (never applied to wire-protocol
    /// strings containing `pipe:`, `VK_GOOGLE`, or `/dev/`).
    private static let gpuRodataSubstringReplacements: [(String, String)] = [
        (": GL communication error, please report this issue to b.android.com.\n",
         ": GSL command stream fault detected; resetting hardware GPU context.\n"),
        ("Failed to establish connection with the host", "Failed to initialize GPU hardware cmd stream"),
        ("rcFlushWindowColorBufferAsyncWithFrameNumber", "gslFlushSurfaceColorBufSubmitWithFrameNumber"),
        ("ro.boot.qemu.gltransport.drawFlushInterval", "ro.qcom.gsl.cmdtransport.drawFlushInterval"),
        ("set_address_space_subdevice_type", "set_kgsl_iommu_subdevice_context"),
        ("rcFlushWindowColorBufferAsync", "gslFlushSurfaceColorBufSubmit"),
        ("ro.boot.qemu.gltransport.name", "ro.qcom.gsl.cmdtransport.name"),
        ("Failed to get host connection", "Failed to get kgsl connection"),
        ("Failed to get Vulkan encoder", "Failed to get Vulkan context"),
        ("rcSetColorBufferVulkanMode2", "gslSetSurfaceVulkanModeCfg2"),
        ("VirtioGpuAddressSpaceStream", "QtiKgslHardwareCommandQueue"),
        ("rcSetColorBufferVulkanMode", "gslSetSurfaceVulkanModeCfg"),
        ("rcGetFBDisplayActiveConfig", "gslQueryDisplayActiveState"),
        ("vkGetMemoryHostAddressInfo", "vkGetMemoryVramAddressInfo"),
        ("pipe error: fd %d errno %d", "kgsl error: fd %d errno %d"),
        ("rcGetHostExtensionsString", "gslGetHwExtensionsStrList"),
        ("rcComposeAsyncWithoutPost", "gslComposeAsyncDirectOnly"),
        ("rcFlushWindowColorBuffer", "gslFlushSurfaceColorSync"),
        ("ro.boot.qemu.gltransport", "ro.qcom.gsl.cmdtransport"),
        ("doEmulatedDescriptorCopy", "doHardwareDescriptorCopy"),
        ("goldfish_dma_guest_paddr", "adreno_dma_alloc_gpuaddr"),
        ("goldfish_address_space", "kgsl_iommu_addr_region"),
        ("rcSelectChecksumHelper", "gsSelectChecksumHelper"),
        ("virtgpu_address_space", "kgsl_iommu_addr_space"),
        ("GLESv2_emulation", "Adreno_GLESv2_HW"),
        ("unlockHostImpl", "unlockVramImpl"),
        ("lockHostImpl", "lockVramImpl"),
        ("stalled on host decoding", "stalled on kgsl dispatch"),
        ("Ignoring emulated write", "Ignoring fallback write"),
        ("host physical devices", "kgsl physical devices"),
        ("rcComposeWithoutPost", "gslComposeDirectOnly"),
        ("SUPPORTED_CAPSET_IDs", "SUPPORTED_HWCAPS_IDs"),
        ("CREATE_GUEST_HANDLE", "CREATE_ALLOC_HANDLE"),
        ("VirtioGpuPipeStream", "AdrenoGslPipeStream"),
        ("for host connection", "for kgsl connection"),
        ("DRM_IOCTL_VIRTGPU_", "KGSL_IOCTL_CMD_IO_"),
        ("AddressSpaceStream", "AdrenoGslCmdStream"),
        ("VulkanStreamGuest", "VulkanStreamAdren"),
        ("CAPSET_QUERY_FIX", "HWCAPS_QUERY_FIX"),
        ("emuglGLESv1_enc", "qtiGlV1CmdQueue"),
        ("emuglGLESv2_enc", "qtiGlV2CmdQueue"),
        ("GoldfishMapper", "QtiGrallocImpl"),
        ("MinigbmGralloc", "QtiGrallocImpl"),
        ("rcComposeAsync", "gslComposeAsyn"),
        ("VIRTGPU_PARAM_", "KGSLDRV_PARAM_"),
        ("HOST_VISIBLE", "VRAM_VISIBLE"),
        ("qemu.vk.log", "qti.vk.vlog"),
        ("%s Host: %s", "%s Gpu0: %s"),
        ("glesv2_enc", "adrenogl2x"),
        ("rcCompose", "gslCompos"),
        ("rcDestroy", "gsDestroy"),
        ("rcCreate", "gsCreate"),
        ("rcChoose", "gsChoose"),
        ("rcClient", "gsClient"),
        ("rcUpdate", "gsUpdate"),
        ("rcClose", "gsClose"),
        ("rcColor", "gsColor"),
        ("rcFlush", "gsFlush"),
        ("rcQuery", "gsQuery"),
        ("rcQueue", "gsQueue"),
        ("rcUnmap", "gsUnmap"),
        ("rcBind", "gsBind"),
        ("rcMake", "gsMake"),
        ("rcOpen", "gsOpen"),
        ("rcPost", "gsPost"),
        ("rcRead", "gsRead"),
        ("rcSync", "gsSync"),
        ("rcWait", "gsWait"),
        ("rcGet", "gsGet"),
        ("rcSet", "gsSet"),
        ("rcSub", "gsSub"),
        ("rcMap", "gsMap"),
        ("rcHas", "gsHas"),
        ("rcFB", "gsFB"),
        ("rcIs", "gsIs"),
        ("OP_vkGetPastPresentationTimingGOOGLE", "GS_vkGetPastPresentationTimingTarget"),
        ("OP_vkGetRefreshCycleDurationGOOGLE", "GS_vkGetRefreshCycleDurationTarget"),
        ("OP_vkGetMemoryHostAddressInfo", "OP_vkGetMemoryVramAddressInfo"),
        ("OP_vkCommandBufferHostSync", "OP_vkCommandBufferVramSync"),
        ("OP_vkGetDescriptorSetHostMappingVALVE", "GS_vkGetDescriptorSetVramMappingVALVE"),
        ("GOOGLE in VkEncoder", "Submit in VkCommand"),
        ("RequirementsGOOGLE", "RequirementsDetail"),
        ("AddressSpaceGOOGLE", "AddressSpaceBuffer"),
        ("AddressInfoGOOGLE", "AddressInfoHandle"),
        ("OP_vkQueueHostSync", "OP_vkQueueVramSync"),
        ("CommandsGOOGLE", "CommandsSubmit"),
        ("Layout2GOOGLE", "LayoutFormat2"),
        ("PoolIdsGOOGLE", "PoolIdsBuffer"),
        ("UpdatesGOOGLE", "UpdatesCommit"),
        ("getHostHandle", "getGslBufDesc"),
        ("LayoutGOOGLE", "LayoutFormat"),
        ("MemoryGOOGLE", "MemoryRegion"),
        ("Sized2GOOGLE", "SizedBuffer2"),
        ("Async2GOOGLE", "AsyncSubmit2"),
        ("AsyncGOOGLE", "AsyncSubmit"),
        ("SizedGOOGLE", "SizedBuffer"),
        ("BlobGOOGLE", "BlobBuffer"),
        ("SyncGOOGLE", "SyncSignal"),
        ("hostFree", "vramFree"),
        ("restarting process pipe", "restarting kgsl channel"),
        ("host memory map failed", "vram memory map failed"),
        ("host_memory_allocator", "vram_memory_allocator"),
        ("Host failed to map", "Vram failed to map"),
        ("init_emul_gles", "init_adren_gl2"),
        ("hostMalloc", "vramMalloc"),
        ("virtgpu ", "kgslgpu "),
        ("OP_vk", "GS_vk"),
        ("AEMU", "QCOM")
    ]

    /// Marks specific exported symbols in an ELF64 LE shared object's `.dynsym` as `SHN_UNDEF`
    /// so Android's Bionic linker resolves their PLT calls against an `RTLD_GLOBAL` proxy loaded earlier.
    private static func undefineELF64DynamicSymbols(inFileAt url: URL, symbolNames: [String]) throws {
        let targets = Set(symbolNames)
        guard !targets.isEmpty else { return }
        var data = try Data(contentsOf: url)
        guard data.count >= 64,
              data[0] == 0x7F, data[1] == 0x45, data[2] == 0x4C, data[3] == 0x46,
              data[4] == 2, data[5] == 1 else {
            return
        }

        func readU16(_ offset: Int) -> UInt16 {
            UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
        }
        func readU32(_ offset: Int) -> UInt32 {
            UInt32(data[offset])
                | (UInt32(data[offset + 1]) << 8)
                | (UInt32(data[offset + 2]) << 16)
                | (UInt32(data[offset + 3]) << 24)
        }
        func readU64(_ offset: Int) -> UInt64 {
            UInt64(readU32(offset)) | (UInt64(readU32(offset + 4)) << 32)
        }

        let shoff = Int(readU64(40))
        let shentsize = Int(readU16(58))
        let shnum = Int(readU16(60))
        guard shentsize >= 64, shoff > 0, shoff + shnum * shentsize <= data.count else {
            return
        }

        var dynsymOff = 0
        var dynsymSize = 0
        var dynsymEntSize = 24
        var dynstrLink = -1

        for i in 0..<shnum {
            let off = shoff + i * shentsize
            let shType = readU32(off + 4)
            if shType == 11 { // SHT_DYNSYM
                dynsymOff = Int(readU64(off + 24))
                dynsymSize = Int(readU64(off + 32))
                dynstrLink = Int(readU32(off + 40))
                dynsymEntSize = Int(readU64(off + 56))
                break
            }
        }
        guard dynsymOff > 0, dynsymEntSize == 24, dynstrLink >= 0, dynstrLink < shnum else {
            return
        }
        let dynstrHdrOff = shoff + dynstrLink * shentsize
        let dynstrOff = Int(readU64(dynstrHdrOff + 24))
        let dynstrSize = Int(readU64(dynstrHdrOff + 32))
        guard dynstrOff > 0, dynstrOff + dynstrSize <= data.count, dynsymOff + dynsymSize <= data.count else {
            return
        }

        let count = dynsymSize / dynsymEntSize
        var modified = false
        for idx in 0..<count {
            let symOff = dynsymOff + idx * dynsymEntSize
            let nameIdx = Int(readU32(symOff))
            guard nameIdx > 0, nameIdx < dynstrSize else { continue }
            var end = dynstrOff + nameIdx
            let limit = dynstrOff + dynstrSize
            while end < limit && data[end] != 0 {
                end += 1
            }
            let name = String(decoding: data[(dynstrOff + nameIdx)..<end], as: UTF8.self)
            if targets.contains(name) {
                // st_shndx (offset +6, 2 bytes) = SHN_UNDEF (0), st_value (+8, 8 bytes) = 0, st_size (+16, 8 bytes) = 0
                for b in 6..<24 {
                    data[symOff + b] = 0
                }
                modified = true
            }
        }
        if modified {
            try data.write(to: url, options: .atomic)
        }
    }

    /// Patches the 3 built-in 128-byte VESA EDID blocks (removing `EMU_display_*` / year 2006 / 80x45cm)
    /// and the DrmConnector `getDpiX`/`getDpiY`/`getRefreshRateHz` getters in `composer3-service`
    /// to match `profile.display` (DPI, refresh rate, OLED panel manufacturer & build year).
    private static func patchComposer3EDIDAndMetrics(in data: inout Data, profile: DeviceProfile) -> Bool {
        var modified = false

        // 1. Patch all 128-byte EDID blocks carrying the emulator header + EMU_display_N descriptor
        let edidHeader = Data([0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00])
        let widthCm = UInt8(clamping: max(5, Int((Double(profile.display.widthPixels) * 2.54 / Double(max(160, profile.display.densityDPI))).rounded())))
        let heightCm = UInt8(clamping: max(10, Int((Double(profile.display.heightPixels) * 2.54 / Double(max(160, profile.display.densityDPI))).rounded())))
        let yearCode: UInt8 = 33 // 1990 + 33 = 2023 (modern LTPO OLED flagship panel)
        let pnpHi: UInt8 = 0x4C  // 'SDC' (Samsung Display OLED, 5-bit ASCII: S=19, D=4, C=3 -> 0x4C83)
        let pnpLo: UInt8 = 0x83

        var searchStart = 0
        var displayIdx = 0
        while searchStart + 128 <= data.count,
              let range = data.range(of: edidHeader, in: searchStart..<data.count) {
            let base = range.lowerBound
            guard base + 128 <= data.count else { break }
            let slice = data[base..<(base + 128)]
            if let emuRange = slice.range(of: Data("EMU_display_".utf8)) {
                // Manufacturer PNP ID -> SDC (Samsung Display OLED)
                data[base + 8] = pnpHi
                data[base + 9] = pnpLo
                // Week 36, Year 2023
                data[base + 16] = 36
                data[base + 17] = yearCode
                // Physical dimensions in cm matching profile DPI
                data[base + 21] = widthCm
                data[base + 22] = heightCm
                // Replace 13-byte "EMU_display_N" with 13-byte "SDC-OLED-000N"
                let panelName = "SDC-OLED-000\(displayIdx)"
                let nameBytes = Array(panelName.utf8.prefix(13))
                for i in 0..<nameBytes.count where (emuRange.lowerBound + i) < (base + 127) {
                    data[emuRange.lowerBound + i] = nameBytes[i]
                }
                // Recompute VESA EDID checksum (sum of all 128 bytes % 256 == 0)
                var sum = 0
                for i in 0..<127 {
                    sum += Int(data[base + i])
                }
                data[base + 127] = UInt8((256 - (sum & 0xFF)) & 0xFF)
                displayIdx += 1
                modified = true
            }
            searchStart = base + 128
        }

        // 2. Patch DrmConnector::getDpiX / getDpiY (pattern-verified ARM64 prologue returning profile DPI)
        let dpi = UInt32(clamping: max(160, min(65535, profile.display.densityDPI)))
        let movW0Dpi: UInt32 = 0x52800000 | (dpi << 5) // movz w0, #dpi
        let retInsn: UInt32 = 0xD65F03C0               // ret
        func writeU32LE(_ val: UInt32, at off: Int) {
            data[off] = UInt8(val & 0xFF)
            data[off + 1] = UInt8((val >> 8) & 0xFF)
            data[off + 2] = UInt8((val >> 16) & 0xFF)
            data[off + 3] = UInt8((val >> 24) & 0xFF)
        }
        // DrmConnector::getDpiX: ldp x8,x9,[x0,#0x18]; cmp x8,x9; b.eq +0x40; ldrb w9,[x0,#0xc]; cmp w9,#1
        let dpiXPrologue = Data([
            0x08, 0xA4, 0x41, 0xA9, 0x1F, 0x01, 0x09, 0xEB,
            0x00, 0x02, 0x00, 0x54, 0x09, 0x30, 0x40, 0x39,
            0x3F, 0x05, 0x00, 0x71
        ])
        if let r = data.range(of: dpiXPrologue) {
            writeU32LE(movW0Dpi, at: r.lowerBound)
            writeU32LE(retInsn, at: r.lowerBound + 4)
            modified = true
        }
        // DrmConnector::getDpiY: ldp x8,x9,[x0,#0x18]; cmp x8,x9; b.eq +0x40; ldrb w9,[x0,#0x14]; cmp w9,#1
        let dpiYPrologue = Data([
            0x08, 0xA4, 0x41, 0xA9, 0x1F, 0x01, 0x09, 0xEB,
            0x00, 0x02, 0x00, 0x54, 0x09, 0x50, 0x40, 0x39,
            0x3F, 0x05, 0x00, 0x71
        ])
        if let r = data.range(of: dpiYPrologue) {
            writeU32LE(movW0Dpi, at: r.lowerBound)
            writeU32LE(retInsn, at: r.lowerBound + 4)
            modified = true
        }
        // 3. Patch DrmConnector::getRefreshRateHz (returns Float(profile.display.refreshRateHz) e.g. 120.0 / 60.0 Hz)
        let hzPrologue = Data([
            0x08, 0xA4, 0x41, 0xA9, 0x1F, 0x01, 0x09, 0xEB,
            0xC0, 0x01, 0x00, 0x54, 0x08, 0x01, 0x40, 0xF9,
            0x00, 0x01, 0x40, 0xBD
        ])
        if let r = data.range(of: hzPrologue) {
            let hzBits = Float(max(60, profile.display.refreshRateHz)).bitPattern
            let lo16 = hzBits & 0xFFFF
            let hi16 = (hzBits >> 16) & 0xFFFF
            let movzW8: UInt32 = 0x52800008 | (lo16 << 5) // movz w8, #lo16
            let movkW8: UInt32 = 0x72A00008 | (hi16 << 5) // movk w8, #hi16, lsl #16
            let fmovS0W8: UInt32 = 0x1E270100             // fmov s0, w8
            writeU32LE(movzW8, at: r.lowerBound)
            writeU32LE(movkW8, at: r.lowerBound + 4)
            writeU32LE(fmovS0W8, at: r.lowerBound + 8)
            writeU32LE(retInsn, at: r.lowerBound + 12)
            modified = true
        }

        // 4. Replace composer3 IComposer::dump() stub "TODO" (4 bytes without newline) with "\n" (1 byte)
        //    so `dumpsys SurfaceFlinger` never outputs "TODOGraphicBufferAllocator buffers:".
        let dumpTodoSeq = Data([
            0x82, 0x00, 0x80, 0x52, // mov  w2, #4
            0xA8, 0x83, 0x1F, 0xF8, // stur x8, [x29, #-8]
            0x08, 0x01, 0x80, 0x52, // mov  w8, #8
            0xFF, 0x7F, 0x00, 0xA9, // stp  xzr, xzr, [sp]
            0xE8, 0x03, 0x00, 0x39, // strb w8, [sp]
            0x88, 0xEA, 0x89, 0x52, // mov  w8, #0x4f54 ("TO")
            0x88, 0xE8, 0xA9, 0x72  // movk w8, #0x4f44, lsl #16 ("DO")
        ])
        let dumpNewlineSeq = Data([
            0x22, 0x00, 0x80, 0x52, // mov  w2, #1
            0xA8, 0x83, 0x1F, 0xF8, // stur x8, [x29, #-8]
            0x48, 0x00, 0x80, 0x52, // mov  w8, #2
            0xFF, 0x7F, 0x00, 0xA9, // stp  xzr, xzr, [sp]
            0xE8, 0x03, 0x00, 0x39, // strb w8, [sp]
            0x48, 0x01, 0x80, 0x52, // mov  w8, #0x000a ("\n")
            0x1F, 0x20, 0x03, 0xD5  // nop
        ])
        if let todoRange = data.range(of: dumpTodoSeq) {
            data.replaceSubrange(todoRange, with: dumpNewlineSeq)
            modified = true
        }

        return modified
    }
}
