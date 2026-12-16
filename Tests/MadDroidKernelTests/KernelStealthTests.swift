import CryptoKit
import Foundation
import MadDroidDomain
import MadDroidInfrastructure
import MadDroidKernel
import MadDroidProfile
import MadDroidStealth
import Testing

@Suite("MadDroidKernel Stage 2 Real Artifacts")
struct KernelStealthTests {
    @Test("Compiles real ARM64 Device Tree Blob (.dts -> .dtb) via dtc with S24 Ultra chosen properties")
    func realDeviceTreeCompilation() async throws {
        let env = try HostEnvironmentResolver().resolve()
        let repo = JSONDeviceProfileRepository()
        let s24 = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")
        let identity = try DeviceIdentityFactory().generateIdentity(for: s24)

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("maddroid_dtb_test_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let instance = makeTestInstance(bundleDir: tempDir, profile: s24, identity: identity)
        let dtsText = try DeviceTreeSourceGenerator().generateDTS(instance: instance, profile: s24)
        let dtsURL = tempDir.appendingPathComponent("device.dts")
        let dtbURL = tempDir.appendingPathComponent("device.dtb")
        try Data(dtsText.utf8).write(to: dtsURL, options: .atomic)

        let compiler = DeviceTreeCompiler(
            dtcExecutable: env.dtcExecutable,
            executor: FoundationProcessExecutor()
        )
        try await compiler.compile(dtsSourceURL: dtsURL, outputDTBURL: dtbURL)

        let dtbBytes = try Data(contentsOf: dtbURL)
        #expect(dtbBytes.count > 512)
        #expect(dtbBytes.range(of: Data("sec_touchscreen".utf8)) != nil)
        #expect(dtbBytes.range(of: Data("Qualcomm Technologies, Inc. Pineapple".utf8)) != nil)
    }

    @Test("GKIKernelBinaryPatcher rejects oversized banner patch with kernelPatchOverflow")
    func kernelPatchOverflowFailsFast() throws {
        var fakeKernel = Data(repeating: 0, count: 1024)
        // ARM64 magic 0x644D5241 little-endian at 0x38
        fakeKernel[0x38] = 0x41
        fakeKernel[0x39] = 0x52
        fakeKernel[0x3A] = 0x4D
        fakeKernel[0x3B] = 0x64
        let shortBanner = Data("Linux version 5.10.0-test (u@h) #1 SMP\n".utf8)
        fakeKernel.replaceSubrange(0x80..<(0x80 + shortBanner.count), with: shortBanner)

        let patcher = GKIKernelBinaryPatcher(
            gzipExecutable: URL(fileURLWithPath: "/usr/bin/gzip"),
            executor: FoundationProcessExecutor()
        )
        let tooLongMiddle = String(repeating: "A", count: 80)
        let tooLongBanner = "Linux version 6.1.75-test (\(tooLongMiddle)) #1 SMP PREEMPT Thu Jun 13 09:42:18 KST 2024"

        #expect(throws: MadDroidError.kernelPatchOverflow(
            slotBytes: shortBanner.count,
            replacementBytes: tooLongBanner.utf8.count + 1
        )) {
            _ = try patcher.patchUncompressedImageData(
                fakeKernel,
                sourcePath: "synthetic",
                targetKernelRelease: "6.1.75-test",
                targetKernelVersionString: tooLongBanner
            )
        }
    }

    @Test("KeyboxXMLValidator accepts complete ECDSA+RSA keybox and rejects incomplete keybox")
    func keyboxValidation() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("maddroid_keybox_test_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let validXML = """
        <?xml version="1.0"?>
        <AndroidAttestation>
          <NumberOfKeyboxes>1</NumberOfKeyboxes>
          <Keybox DeviceID="SM-S928B-TEST-001">
            <Key algorithm="ecdsa">
              <PrivateKey format="pem">-----BEGIN EC PRIVATE KEY-----
        MOCKTESTDATA
        -----END EC PRIVATE KEY-----</PrivateKey>
              <CertificateChain>
                <NumberOfCertificates>1</NumberOfCertificates>
                <Certificate format="pem">-----BEGIN CERTIFICATE-----
        MOCKCERT
        -----END CERTIFICATE-----</Certificate>
              </CertificateChain>
            </Key>
            <Key algorithm="rsa">
              <PrivateKey format="pem">-----BEGIN RSA PRIVATE KEY-----
        MOCKTESTDATA
        -----END RSA PRIVATE KEY-----</PrivateKey>
              <CertificateChain>
                <NumberOfCertificates>1</NumberOfCertificates>
                <Certificate format="pem">-----BEGIN CERTIFICATE-----
        MOCKCERT
        -----END CERTIFICATE-----</Certificate>
              </CertificateChain>
            </Key>
          </Keybox>
        </AndroidAttestation>
        """
        let validURL = tempDir.appendingPathComponent("valid_keybox.xml")
        try Data(validXML.utf8).write(to: validURL, options: .atomic)

        let validator = KeyboxXMLValidator()
        let info = try validator.validate(fileAt: validURL)
        #expect(info.deviceID == "SM-S928B-TEST-001")
        #expect(info.ecdsaCertificateCount == 1)
        #expect(info.rsaCertificateCount == 1)
        #expect(info.sha256Digest.count == 64)

        let brokenURL = tempDir.appendingPathComponent("broken_keybox.xml")
        try Data("<AndroidAttestation><Keybox DeviceID=\"X\"></Keybox></AndroidAttestation>".utf8)
            .write(to: brokenURL, options: .atomic)

        #expect(throws: MadDroidError.self) {
            _ = try validator.validate(fileAt: brokenURL)
        }
    }

    @Test("KernelArtifactComposer builds real patched S24 Ultra Image.gz, multi-cpio LZ4 stealth ramdisk, DTB, and Custom QEMU HVF args")
    func fullRealBootArtifactsComposition() async throws {
        let env = try HostEnvironmentResolver().resolve()
        let repo = JSONDeviceProfileRepository()
        let s24 = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")
        let identity = try DeviceIdentityFactory().generateIdentity(for: s24)

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("maddroid_kernel_compose_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let instance = makeTestInstance(bundleDir: tempDir, profile: s24, identity: identity)
        let executor = FoundationProcessExecutor()
        let composer = KernelArtifactComposer(
            hostEnvironment: env,
            executor: executor,
            enableOfflineSystemBaking: false
        )

        let bundle = try await composer.buildBootArtifacts(instance: instance, profile: s24)

        #expect(FileManager.default.fileExists(atPath: bundle.patchedKernelImageURL.path))
        #expect(FileManager.default.fileExists(atPath: bundle.stealthRamdiskURL.path))
        #expect(FileManager.default.fileExists(atPath: bundle.deviceTreeBlobURL.path))
        #expect(FileManager.default.fileExists(atPath: bundle.manifestURL.path))
        #expect(bundle.manifest.kernelImageSHA256.count == 64)
        #expect(bundle.manifest.stealthRamdiskSHA256.count == 64)
        #expect(bundle.manifest.deviceTreeBlobSHA256.count == 64)

        // Verify patched kernel decompresses with valid ARM64 magic, S24 Ultra linux_banner,
        // linux_proc_banner, and init_uts_ns.name.release
        let decompressedKernel = try await executor.runRawData(
            executableURL: env.gzipExecutable,
            arguments: ["-dc", bundle.patchedKernelImageURL.path],
            environment: [:]
        )
        _ = try ARM64KernelHeaderValidator().validate(
            imageData: decompressedKernel,
            sourcePath: bundle.patchedKernelImageURL.path
        )
        let expectedEffectiveRelease = KernelReleaseCompatibility.effectiveUTSRelease(
            profileRelease: s24.soc.kernelRelease,
            apiLevel: .android12API31
        )
        #expect(expectedEffectiveRelease == "5.10.198-android12-9-29132620-abS928BXXS3AXFE")
        #expect(
            KernelReleaseCompatibility.effectiveUTSRelease(
                profileRelease: s24.soc.kernelRelease,
                apiLevel: .android16API361
            ) == s24.soc.kernelRelease
        )
        #expect(decompressedKernel.range(of: Data("Linux version \(expectedEffectiveRelease)".utf8)) != nil)
        #expect(decompressedKernel.range(of: Data("%s version %s (kleaf@build-host)".utf8)) != nil)
        #expect(decompressedKernel.range(of: Data("#1 SMP PREEMPT Thu Jun 13 09:42:18 KST 2024".utf8)) != nil)

        // Verify stealth ramdisk ends with Linux bootconfig trailer and decompresses cleanly as LZ4+CPIO
        let rawRamdiskBytes = try Data(contentsOf: bundle.stealthRamdiskURL)
        let bcMagic = Data("#BOOTCONFIG\n".utf8)
        #expect(rawRamdiskBytes.suffix(bcMagic.count) == bcMagic)
        let bcSizeOffset = rawRamdiskBytes.count - bcMagic.count - 8
        let bcPayloadSize = Int(
            UInt32(rawRamdiskBytes[bcSizeOffset])
                | (UInt32(rawRamdiskBytes[bcSizeOffset + 1]) << 8)
                | (UInt32(rawRamdiskBytes[bcSizeOffset + 2]) << 16)
                | (UInt32(rawRamdiskBytes[bcSizeOffset + 3]) << 24)
        )
        let bcPayload = rawRamdiskBytes.subdata(in: (bcSizeOffset - bcPayloadSize)..<bcSizeOffset)
        let bcText = String(decoding: bcPayload, as: UTF8.self)
        #expect(bcText.contains("androidboot.boot_devices = \"4010000000.pcie\""))
        #expect(bcText.contains("androidboot.hardware = \"qcom\""))
        let pureLZ4URL = tempDir.appendingPathComponent("ramdisk_no_bc.lz4")
        try rawRamdiskBytes.prefix(bcSizeOffset - bcPayloadSize).write(to: pureLZ4URL, options: .atomic)
        let decompressedRamdisk = try await executor.runRawData(
            executableURL: env.lz4Executable,
            arguments: ["-dc", pureLZ4URL.path],
            environment: [:]
        )
        let ramdiskInspection = try CPIOArchiveMerger().inspect(
            archiveData: decompressedRamdisk,
            sourcePath: bundle.stealthRamdiskURL.path
        )
        #expect(ramdiskInspection.entryPaths.contains("init"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/init.maddroid.rc"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/maddroid-stealthd"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/maddroid-wifi-radios"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/libmaddroid_ril_proxy.so"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/maddroid_telephony_spoof.json"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/maddroid_network_spoof.json"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/libGLESv2_maddroid_proxy.so"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/libEGL_maddroid_proxy.so"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/libvulkan_maddroid_hal.so"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/maddroid_props.env"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/maddroid_sensor_spoof.tsv"))
        #expect(ramdiskInspection.entryPaths.contains("overlay.d/sbin/maddroid_cpuinfo.fake"))

        // Verify CustomQemuHVFEngine arguments include HVF, GICv3, DTB, PCI UFS (LUN 0/1/2), 192.168.137.0/24 NAT, and QMP (zero virtio-balloon / 9p)
        let qemuEngine = CustomQemuHVFEngine(
            hostEnvironment: env,
            kernelBuilder: composer,
            diskManager: QCow2DiskManager(qemuImgExecutable: env.qemuImgExecutable, executor: executor)
        )
        let qemuArgs = qemuEngine.buildQEMUArguments(
            instance: instance,
            profile: s24,
            artifacts: bundle,
            systemImageURL: tempDir.appendingPathComponent("system.img"),
            dataDiskURL: tempDir.appendingPathComponent("userdata-ufs.img"),
            swapDiskURL: tempDir.appendingPathComponent("metadata-ufs.img"),
            qmpSocketURL: tempDir.appendingPathComponent("qmp.sock")
        )
        #expect(qemuArgs.contains("hvf"))
        #expect(qemuArgs.contains("virt,highmem=on,gic-version=3"))
        #expect(qemuArgs.contains("-dtb"))
        #expect(qemuArgs.contains(where: { $0.contains("ufs,id=ufs0,addr=0x4") }))
        #expect(qemuArgs.contains("ufs-lu,bus=ufs0,lun=0,drive=hd0"))
        #expect(qemuArgs.contains("ufs-lu,bus=ufs0,lun=1,drive=hd1"))
        #expect(qemuArgs.contains("ufs-lu,bus=ufs0,lun=2,drive=hd2"))
        #expect(!qemuArgs.contains("virtio-balloon-pci"))
        #expect(!qemuArgs.contains(where: { $0.contains("MadDroidShared") }))
        #expect(qemuArgs.contains(where: { $0.contains("net=192.168.137.0/24") }))
        #expect(!qemuArgs.contains(where: { $0.contains("10.0.2.") }))
        #expect(instance.adbSerial == "127.0.0.1:5555")
    }

    @Test("ARM64InstructionEncoder produces bit-exact B, ADRP, ADD, MOV, and decodes LDR offsets")
    func arm64InstructionEncodingExactness() throws {
        // Golden llvm-objdump check: 0x2c2e8: adrp x8, 0x1c49000 == 0xB000E0E8
        let adrp = try ARM64InstructionEncoder.encodeADRP(register: 8, from: 0x2C2E8, to: 0x1C49000)
        #expect(adrp == 0xB000_E0E8)

        // Golden llvm-objdump check: add x9, x9, #0xd98 == 0x91366129
        let addImm = ARM64InstructionEncoder.encodeAddImmediate12(dest: 9, source: 9, imm12: 0xD98)
        #expect(addImm == 0x9136_6129)

        // mov w8, #1 == 0x52800028
        let movW8 = ARM64InstructionEncoder.encodeMovWImmediate(dest: 8, imm16: 1)
        #expect(movW8 == 0x5280_0028)

        // Golden llvm-objdump check: cluster_id_show ldr w8, [x0, #0x2a4] == 0xB942A408
        #expect(ARM64InstructionEncoder.decodeUnsignedLdrW32Offset(instruction: 0xB942_A408, baseRegister: 0) == 0x2A4)
        // Golden llvm-objdump check: show_scaling_cur_freq ldr w0, [x0, #0x1c] == 0xB9401C00
        #expect(ARM64InstructionEncoder.decodeUnsignedLdrW32Offset(instruction: 0xB940_1C00, baseRegister: 0) == 0x1C)
        // Golden llvm-objdump check: kobject_get_path ldr x21, [x21, #0x18] == 0xF9400EB5
        #expect(ARM64InstructionEncoder.decodeUnsignedLdrX64Offset(instruction: 0xF940_0EB5, baseRegister: 21) == 0x18)

        // Branch encoding round-trip (+0x1000 bytes = +0x400 words)
        let branch = try ARM64InstructionEncoder.encodeUnconditionalBranch(from: 0x296CC, to: 0x2A6CC)
        #expect(branch == 0x1400_0400)
    }

    @Test("GKIHardwareProfilePatcher dynamically parses Linux 6.1 kallsyms and patches S24 Ultra + Xiaomi 14 Pro profiles")
    func stage3Ring0GKIHardwareProfilePatching() async throws {
        let env = try HostEnvironmentResolver().resolve()
        let android14Kernel = env.systemImageDirectory(for: .android14API34).appendingPathComponent("kernel-ranchu")
        guard FileManager.default.fileExists(atPath: android14Kernel.path) else {
            return
        }
        let stubURL = env.guestNativeBinariesDirectory.appendingPathComponent("kernel_profile_stub.bin")
        #expect(FileManager.default.fileExists(atPath: stubURL.path))

        let executor = FoundationProcessExecutor()
        let rawKernel = try await executor.runRawData(
            executableURL: env.gzipExecutable,
            arguments: ["-dc", android14Kernel.path],
            environment: [:]
        )

        let parser = KernelKallsymsParser()
        let kallsyms = try #require(parser.parse(imageData: rawKernel))
        #expect(kallsyms.symbolCount > 50_000)
        let cShowOff = try #require(kallsyms.resolveOffset("c_show", near: "c_start", maxDistance: 0x200))
        let ssbdOff = try #require(kallsyms.resolveUniqueOffset("cpu_show_spec_store_bypass"))
        let timeInStateOff = try #require(kallsyms.resolveUniqueOffset("show_time_in_state"))
        let procTimeInStateOff = try #require(kallsyms.resolveUniqueOffset("proc_time_in_state_show"))
        let ueventShowOff = try #require(kallsyms.resolveUniqueOffset("uevent_show"))
        let clusterCPUsReadOff = try #require(kallsyms.resolveUniqueOffset("cluster_cpus_read"))
        let clusterCPUsListReadOff = try #require(kallsyms.resolveUniqueOffset("cluster_cpus_list_read"))
        #expect(kallsyms.resolveUniqueOffset("version_proc_show") != nil)
        #expect(kallsyms.resolveUniqueOffset("cmdline_proc_show") != nil)
        #expect(kallsyms.resolveUniqueOffset("show_scaling_cur_freq") != nil)
        #expect(kallsyms.resolveUniqueOffset("elf_hwcap") != nil)
        #expect(kallsyms.resolveUniqueOffset("seq_puts") != nil)
        #expect(kallsyms.resolveUniqueOffset("cpu_subsys") != nil)

        let repo = JSONDeviceProfileRepository()
        let identityFactory = DeviceIdentityFactory()
        let patcher = GKIHardwareProfilePatcher()
        let topologyBuilder = CPUClusterTopologyBuilder()

        // Verify authentic IPC-weighted EAS cpu_capacity & cluster bitmask/list topology on S24 Ultra
        let s24Profile = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")
        let s24Cores = try topologyBuilder.buildCoreTopologies(for: s24Profile)
        #expect(s24Cores.count == 8)
        #expect(s24Cores[0].capacity < 450 && s24Cores[0].capacity > 340) // Cortex-A520 IPC-weighted (~396)
        #expect(s24Cores[7].capacity == 1024)                             // Cortex-X4 Prime = 1024
        #expect(s24Cores[0].clusterCPUsHex == "03" && s24Cores[0].clusterCPUsList == "0-1")
        #expect(s24Cores[2].clusterCPUsHex == "0c" && s24Cores[2].clusterCPUsList == "2-3")
        #expect(s24Cores[4].clusterCPUsHex == "70" && s24Cores[4].clusterCPUsList == "4-6")
        #expect(s24Cores[7].clusterCPUsHex == "80" && s24Cores[7].clusterCPUsList == "7")

        // Verify regional WMM2025 geomagnetic physics for Vietnam (near magnetic equator: strong H, small Z)
        let vnRegion = RegionTelemetry.forCountryISO("vn")
        #expect(vnRegion.magneticFieldMicroTesla.count == 3)
        #expect(abs(vnRegion.magneticFieldMicroTesla[2]) < 10.0)
        #expect(vnRegion.magneticFieldMicroTesla[1] > 30.0)

        for profileID in ["samsung_galaxy_s24_ultra", "xiaomi_14_pro"] {
            let profile = try repo.loadProfile(byID: profileID)
            let identity = try identityFactory.generateIdentity(for: profile)
            var mutableKernel = rawKernel

            let outcome = try patcher.applyHardwareProfileEmulation(
                to: &mutableKernel,
                stubBinaryURL: stubURL,
                profile: profile,
                identity: identity,
                apiLevel: .android14API34
            )

            switch outcome {
            case let .patched(caveStartOffset, installedHookCount, stubSizeBytes):
                #expect((caveStartOffset & 0xFFF) == 0)
                #expect(installedHookCount >= 25)
                #expect(stubSizeBytes >= 6112)
                let caveMagic = try ARM64InstructionEncoder.readUInt32LE(from: mutableKernel, at: caveStartOffset)
                #expect(caveMagic == 0x504B_444D)
                let caveSlice = mutableKernel[caveStartOffset..<(caveStartOffset + stubSizeBytes)]
                #expect(caveSlice.range(of: Data(profile.soc.cpuHardwareLine.utf8)) != nil)
                #expect(caveSlice.range(of: Data(identity.serialNumber.utf8)) != nil)
                #expect(caveSlice.range(of: Data("androidboot.verifiedbootstate=green".utf8)) != nil)
                // Verify c_show+4, show_time_in_state+4, proc_time_in_state_show+4, uevent_show+4, cluster_cpus*+4 are unconditional B
                for hookedFn in [cShowOff, timeInStateOff, procTimeInStateOff, ueventShowOff, clusterCPUsReadOff, clusterCPUsListReadOff] {
                    let hookInsn = try ARM64InstructionEncoder.readUInt32LE(from: mutableKernel, at: hookedFn + 4)
                    #expect((hookInsn & 0xFC00_0000) == 0x1400_0000)
                }
                // Verify spec_store_bypass+8 is now mov w8, #1 (0x5280_0028)
                let ssbdInsn = try ARM64InstructionEncoder.readUInt32LE(from: mutableKernel, at: ssbdOff + 8)
                #expect(ssbdInsn == 0x5280_0028)
            case let .skippedUnsupportedKernel(reason):
                Issue.record("Expected Android 14 GKI 6.1 kernel to be patched, skipped: \(reason)")
            }
        }
    }

    @Test("Stage 4A: Offline super GPT detection, unique ffmpeg OEM Vorbis audio, ext4 debugfs+SELinux round-trip, and profile-driven storage capacity")
    func stage4AOfflineBakingPrimitives() async throws {
        let env = try HostEnvironmentResolver().resolve()
        let executor = FoundationProcessExecutor()
        let repo = JSONDeviceProfileRepository()
        let identityFactory = DeviceIdentityFactory()
        let s24 = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")
        let xiaomi = try repo.loadProfile(byID: "xiaomi_14_pro")

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("maddroid_stage4a_test_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // 1. AndroidSuperImageEditor GPT detection & VerifiedBootParams textproto
        let editor = AndroidSuperImageEditor()
        let a14SystemImg = env.systemImageDirectory(for: .android14API34).appendingPathComponent("system.img")
        if FileManager.default.fileExists(atPath: a14SystemImg.path) {
            #expect(editor.isAndroidSuperGPTImage(at: a14SystemImg))
        }
        let vbText = editor.buildVerifiedBootParamsTextproto(
            vbmetaSize: 4096,
            vbmetaSHA256Hex: String(repeating: "a", count: 64)
        )
        #expect(vbText.contains("androidboot.vbmeta.size=4096"))
        #expect(vbText.contains("androidboot.vbmeta.hash_alg=sha256"))

        // 2. OEMAudioAssetSynthesizer produces genuine Ogg Vorbis files with distinct SHA-256 across OEMs
        if let ffmpegURL = env.ffmpegExecutable {
            let synthesizer = OEMAudioAssetSynthesizer(ffmpegExecutable: ffmpegURL, executor: executor)
            let s24Audio = try await synthesizer.synthesizeAudioSet(
                for: s24,
                into: tempDir.appendingPathComponent("s24_audio", isDirectory: true)
            )
            let xmAudio = try await synthesizer.synthesizeAudioSet(
                for: xiaomi,
                into: tempDir.appendingPathComponent("xm_audio", isDirectory: true)
            )
            let s24Data = try Data(contentsOf: s24Audio.ringtoneFileURL)
            let xmData = try Data(contentsOf: xmAudio.ringtoneFileURL)
            #expect(s24Data.starts(with: Data("OggS".utf8)))
            #expect(xmData.starts(with: Data("OggS".utf8)))
            #expect(s24Data.range(of: Data("vorbis".utf8)) != nil)
            #expect(s24Data.range(of: Data("Over the Horizon".utf8)) != nil)
            #expect(s24Data.range(of: Data("Xiph.Org libVorbis I 20200704".utf8)) != nil)
            #expect(s24Data.range(of: Data("Lavf".utf8)) == nil)
            #expect(s24Data.range(of: Data("Lavc".utf8)) == nil)
            #expect(s24Data.count > 100_000)
            #expect(SHA256.hash(data: s24Data) != SHA256.hash(data: xmData))
        }

        // 3. Ext4OfflineMutator round-trip (writeFile + mkdir + symlink + security.selinux xattr + e2fsck)
        let mke2fsURL = URL(fileURLWithPath: "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs")
        if let debugfsURL = env.debugfsExecutable,
           let e2fsckURL = env.e2fsckExecutable,
           let resize2fsURL = env.resize2fsExecutable,
           FileManager.default.fileExists(atPath: mke2fsURL.path) {
            let ext4URL = tempDir.appendingPathComponent("tiny.ext4")
            let mkRes = try await executor.run(
                executableURL: mke2fsURL,
                arguments: ["-t", "ext4", "-F", "-q", ext4URL.path, "2M"],
                environment: [:],
                workingDirectory: nil
            )
            #expect(mkRes.exitCode == 0)

            let mutator = Ext4OfflineMutator(
                debugfsExecutable: debugfsURL,
                e2fsckExecutable: e2fsckURL,
                resize2fsExecutable: resize2fsURL,
                executor: executor
            )
            let srcPayload = tempDir.appendingPathComponent("prop.txt")
            let expectedText = "ro.product.model=SM-S928B\n"
            try Data(expectedText.utf8).write(to: srcPayload, options: .atomic)

            try await mutator.applyBatch(
                imageURL: ext4URL,
                operations: [
                    .mkdir(path: "/etc", uid: 0, gid: 0, modeOctal: "0755", selinuxContext: "u:object_r:vendor_configs_file:s0"),
                    .writeFile(hostURL: srcPayload, ext4Path: "/etc/build.prop", uid: 0, gid: 0, modeOctal: "0644", selinuxContext: "u:object_r:vendor_configs_file:s0"),
                    .symlink(target: "build.prop", ext4Path: "/etc/build.link", selinuxContext: "u:object_r:vendor_configs_file:s0")
                ]
            )
            try await mutator.finalizeAndVerify(imageURL: ext4URL)

            let dumpedURL = tempDir.appendingPathComponent("dumped.txt")
            let dumpedOK = try await mutator.dumpFile(imageURL: ext4URL, ext4Path: "/etc/build.prop", toHostURL: dumpedURL)
            #expect(dumpedOK)
            #expect(try String(contentsOf: dumpedURL, encoding: .utf8) == expectedText)
            let ctx = try await mutator.readSELinuxContext(imageURL: ext4URL, ext4Path: "/etc/build.prop")
            #expect(ctx == "u:object_r:vendor_configs_file:s0")
        }

        // 4. Profile-driven sparse userdata storage capacity in config.ini
        let configGen = AOSPConfigIniGenerator()
        for (profile, expectedSizeLine) in [
            (s24, "disk.dataPartition.size=228065M"),
            (xiaomi, "disk.dataPartition.size=456130M")
        ] {
            let bundleDir = tempDir.appendingPathComponent("vm_\(profile.id)", isDirectory: true)
            let identity = try identityFactory.generateIdentity(for: profile)
            let vm = makeTestInstance(bundleDir: bundleDir, profile: profile, identity: identity)
            let (avdRoot, avdName) = try configGen.writeAVDConfiguration(
                instance: vm,
                profile: profile,
                hostEnvironment: env
            )
            let cfgURL = avdRoot
                .appendingPathComponent("\(avdName).avd", isDirectory: true)
                .appendingPathComponent("config.ini")
            let cfgText = try String(contentsOf: cfgURL, encoding: .utf8)
            #expect(cfgText.contains(expectedSizeLine))
            #expect(cfgText.contains("hw.sensors.orientation=no"))
            #expect(cfgText.contains("hw.lcd.vsync=\(max(60, profile.display.refreshRateHz))"))
            // Clean up symlink in ~/Library/Caches/MadDroidEmuAVD/
            try? FileManager.default.removeItem(at: avdRoot)
        }
    }

    @Test("Stage 5: CustomKernelProfileStamper stamps 2452-byte 12-CPU maddroid_profile_v5 ABI across multiple profiles")
    func stage5CustomKernelProfileStamping() async throws {
        let env = try HostEnvironmentResolver().resolve()
        let repo = JSONDeviceProfileRepository()
        let identityFactory = DeviceIdentityFactory()
        let stamper = CustomKernelProfileStamper()
        let executor = FoundationProcessExecutor()

        // Synthetic 2452-byte descriptor buffer verifying exact ABI stamping even before kernel binary exists
        var synthetic = Data(repeating: 0, count: 8192)
        let offset = 4096
        synthetic.replaceSubrange(offset..<(offset + 16), with: CustomKernelProfileStamper.signature)
        func putU32(_ off: Int, _ val: UInt32) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { synthetic.replaceSubrange(off..<(off + 4), with: $0) }
        }
        putU32(offset + 16, CustomKernelProfileStamper.magic)
        putU32(offset + 20, CustomKernelProfileStamper.version)
        putU32(offset + 28, UInt32(CustomKernelProfileStamper.expectedStructSize))

        for profileID in ["samsung_galaxy_s24_ultra", "google_pixel_8_pro", "xiaomi_14_pro"] {
            let profile = try repo.loadProfile(byID: profileID)
            let identity = try identityFactory.generateIdentity(for: profile)
            var copy = synthetic
            let outcome = try stamper.stampProfile(
                into: &copy,
                profile: profile,
                identity: identity,
                apiLevel: .android14API34
            )
            switch outcome {
            case let .stamped(foundOffset, structSize, clusterCount):
                #expect(foundOffset == offset)
                #expect(structSize == CustomKernelProfileStamper.expectedStructSize)
                #expect(clusterCount >= 2 && clusterCount <= 4)
                let slice = copy[foundOffset..<(foundOffset + structSize)]
                #expect(slice.range(of: Data(profile.soc.cpuHardwareLine.utf8)) != nil)
                #expect(slice.range(of: Data(identity.serialNumber.utf8)) != nil)
                #expect(slice.range(of: Data("androidboot.verifiedbootstate=green".utf8)) != nil)
                if profileID == "google_pixel_8_pro" {
                    let stampedCpuCount = try ARM64InstructionEncoder.readUInt32LE(from: copy, at: foundOffset + 32)
                    #expect(stampedCpuCount == 9)
                    #expect(clusterCount == 3)
                    #expect(slice.range(of: Data("VIRTUAL-SKIN".utf8)) != nil)
                    #expect(slice.range(of: Data("ttySAC0".utf8)) != nil)
                }
            case .notCustomMadDroidKernel:
                Issue.record("Expected synthetic descriptor to stamp cleanly for \(profileID)")
            }
        }

        // If the real custom compiled Linux 6.1 ARM64 GKI kernel is present, verify real binary stamping too
        let customKernelURL = env.guestNativeBinariesDirectory.appendingPathComponent("maddroid_gki61_arm64_Image.gz")
        if FileManager.default.fileExists(atPath: customKernelURL.path) {
            let rawCustom = try await executor.runRawData(
                executableURL: env.gzipExecutable,
                arguments: ["-dc", customKernelURL.path],
                environment: [:]
            )
            #expect(stamper.containsProfileDescriptor(in: rawCustom))
            for profileID in ["samsung_galaxy_s24_ultra", "google_pixel_8_pro", "xiaomi_14_pro"] {
                let profile = try repo.loadProfile(byID: profileID)
                let identity = try identityFactory.generateIdentity(for: profile)
                var mutable = rawCustom
                let outcome = try stamper.stampProfile(
                    into: &mutable,
                    profile: profile,
                    identity: identity,
                    apiLevel: .android14API34
                )
                if case let .stamped(_, structSize, clusterCount) = outcome {
                    #expect(structSize == 2452)
                    if profileID == "google_pixel_8_pro" {
                        #expect(clusterCount == 3)
                    } else {
                        #expect(clusterCount == 4)
                    }
                } else {
                    Issue.record("Expected real custom GKI 6.1 kernel to stamp cleanly for \(profileID)")
                }
            }
        }
    }

    @Test("B3a SEPolicy renamer & B3b QEMU DTB patcher + 4K UFS GPT generator preserve binary integrity")
    func b3aSEPolicyAndB3bQemuUFSArtifacts() throws {
        // 1. Verify B3a equal-length SELinux type table & policydb symtab binary patching
        for (oldName, newName) in OfflinePartitionBaker.selinuxTypeRenames {
            #expect(oldName.utf8.count == newName.utf8.count)
        }
        var synthPolicy = Data(repeating: 0, count: 64)
        func appendSymtabEntry(into buf: inout Data, name: String, value: UInt32) {
            var len = UInt32(name.utf8.count).littleEndian
            var val = value.littleEndian
            var prop = UInt32(1).littleEndian
            var bounds = UInt32(0).littleEndian
            buf.append(Data(bytes: &len, count: 4))
            buf.append(Data(bytes: &val, count: 4))
            buf.append(Data(bytes: &prop, count: 4))
            buf.append(Data(bytes: &bounds, count: 4))
            buf.append(Data(name.utf8))
        }
        appendSymtabEntry(into: &synthPolicy, name: "bt_vhci_forwarder", value: 2008)
        appendSymtabEntry(into: &synthPolicy, name: "qemu_props_exec", value: 2048)
        appendSymtabEntry(into: &synthPolicy, name: "qemu_device", value: 2010)
        let originalSize = synthPolicy.count
        let renamed = OfflinePartitionBaker.neutralizePrecompiledSEPolicy(in: &synthPolicy)
        #expect(renamed == 3)
        #expect(synthPolicy.count == originalSize)
        #expect(synthPolicy.range(of: Data("hal_bluetooth_hci".utf8)) != nil)
        #expect(synthPolicy.range(of: Data("oem_hw_ctl_exec".utf8)) != nil)
        #expect(synthPolicy.range(of: Data("oem_io_cdev".utf8)) != nil)
        #expect(synthPolicy.range(of: Data("bt_vhci_forwarder".utf8)) == nil)
        #expect(synthPolicy.range(of: Data("qemu_device".utf8)) == nil)

        // 2. Verify B3b QEMU virt DTS patching strips fw-cfg + virtio_mmio + qemu,platform and sets Pixel 8 Pro model
        let repo = JSONDeviceProfileRepository()
        let pixel = try repo.loadProfile(byID: "google_pixel_8_pro")
        let identity = try DeviceIdentityFactory().generateIdentity(for: pixel)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("maddroid_b3b_test_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let instance = makeTestInstance(bundleDir: tempDir, profile: pixel, identity: identity)

        let rawVirtDTS = """
        /dts-v1/;

        / {
        \tmodel = "linux,dummy-virt";
        \tcompatible = "linux,dummy-virt";

        \tplatform@c000000 {
        \t\tcompatible = "qemu,platform", "simple-bus";
        \t};

        \tfw-cfg@9020000 {
        \t\tcompatible = "qemu,fw-cfg-mmio";
        \t\treg = <0x00 0x9020000 0x00 0x18>;
        \t};

        \tvirtio_mmio@a000000 {
        \t\tcompatible = "virtio,mmio";
        \t\treg = <0x00 0xa000000 0x00 0x200>;
        \t};

        \tpcie@10000000 {
        \t\tcompatible = "pci-host-ecam-generic";
        \t};
        };
        """
        let patchedDTS = DeviceTreeSourceGenerator().patchQEMUVirtDTS(rawVirtDTS, instance: instance, profile: pixel)
        #expect(patchedDTS.contains("model = \"Pixel 8 Pro\";"))
        #expect(patchedDTS.contains("compatible = \"google,husky\", \"google,zuma\";"))
        #expect(patchedDTS.contains("soc@c000000 {"))
        #expect(patchedDTS.contains("compatible = \"android,firmware\";"))
        #expect(patchedDTS.contains("pcie@10000000 {"))
        #expect(!patchedDTS.contains("dummy-virt"))
        #expect(!patchedDTS.contains("fw-cfg@"))
        #expect(!patchedDTS.contains("virtio_mmio@"))
        #expect(!patchedDTS.contains("qemu,platform"))

        // 3. Verify 4K-native single-partition GPT disk writer places EFI PART header at offset 4096
        let gptDiskURL = tempDir.appendingPathComponent("metadata-ufs.img")
        try AndroidSuperImageEditor().createSinglePartitionGPTDisk(
            at: gptDiskURL,
            sizeBytes: 16 * 1024 * 1024,
            partitionName: "metadata",
            gptSectorSize: 4096
        )
        let fh = try FileHandle(forReadingFrom: gptDiskURL)
        defer { try? fh.close() }
        try fh.seek(toOffset: 4096)
        let hdr = try fh.read(upToCount: 8)
        #expect(hdr == Data("EFI PART".utf8))
    }

    private func makeTestInstance(
        bundleDir: URL,
        profile: DeviceProfile,
        identity: DeviceIdentity
    ) -> VirtualMachineInstance {
        let paths = VirtualMachinePaths(bundleDirectory: bundleDir)
        let config = VirtualMachineConfig(
            id: UUID(),
            name: "S24 Ultra Stage2",
            profileID: profile.id,
            apiLevel: .android12API31,
            backend: .customQemuHVF,
            graphicsMode: .hostMetal,
            stealthLevel: .paranoidKernel,
            cpuCoreCount: 4,
            ramMegabytes: 6144,
            displayWidth: profile.display.widthPixels,
            displayHeight: profile.display.heightPixels,
            displayDPI: profile.display.densityDPI,
            orientation: .portrait,
            maxFPS: 120,
            ports: VirtualMachinePorts(consolePort: 5554, adbPort: 5555, grpcPort: 8554),
            createdAt: Date(),
            keyboxXMLPath: nil
        )
        return VirtualMachineInstance(
            config: config,
            identity: identity,
            paths: paths,
            state: .stopped,
            processIdentifier: nil
        )
    }
}
