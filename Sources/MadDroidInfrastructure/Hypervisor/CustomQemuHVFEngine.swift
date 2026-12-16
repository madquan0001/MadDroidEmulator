import Foundation
import MadDroidDomain
import MadDroidKernel

public actor CustomQemuHVFEngine: HypervisorEngine {
    public nonisolated let backendKind: HypervisorBackendKind = .customQemuHVF

    private let hostEnvironment: HostEnvironment
    private let kernelBuilder: KernelBootArtifactBuilding
    private let diskManager: QCow2DiskManager
    private let qmpClient: QMPControlClient
    private let pidStore: RuntimePIDStore
    private let superEditor: AndroidSuperImageEditor
    private var runningProcesses: [UUID: Process] = [:]

    public init(
        hostEnvironment: HostEnvironment,
        kernelBuilder: KernelBootArtifactBuilding,
        diskManager: QCow2DiskManager,
        qmpClient: QMPControlClient = QMPControlClient(),
        pidStore: RuntimePIDStore = RuntimePIDStore(),
        superEditor: AndroidSuperImageEditor = AndroidSuperImageEditor()
    ) {
        self.hostEnvironment = hostEnvironment
        self.kernelBuilder = kernelBuilder
        self.diskManager = diskManager
        self.qmpClient = qmpClient
        self.pidStore = pidStore
        self.superEditor = superEditor
    }

    public func start(instance: VirtualMachineInstance, profile: DeviceProfile) async throws -> VirtualMachineInstance {
        if let active = runningProcesses[instance.id], active.isRunning {
            throw MadDroidError.invalidVirtualMachineState(
                vmID: instance.id,
                expected: .stopped,
                actual: .running
            )
        }

        try FileManager.default.createDirectory(at: instance.paths.avdDirectory, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: instance.paths.logsDirectory, withIntermediateDirectories: true)

        let artifacts = try await kernelBuilder.buildBootArtifacts(instance: instance, profile: profile)
        let dataDiskURL = instance.paths.avdDirectory.appendingPathComponent("userdata-ufs.img")
        let metadataDiskURL = instance.paths.avdDirectory.appendingPathComponent("metadata-ufs.img")

        if !FileManager.default.fileExists(atPath: dataDiskURL.path) {
            // Realistic ~87% decimal usable flash capacity (matches physical UFS 3.1/4.0 userdata partition),
            // stored sparsely on macOS APFS with a valid 4K-native GPT partition named "userdata" pre-formatted ext4.
            let usableGiB = max(UInt64(16), UInt64(Double(profile.storageGigabytes) * 0.87))
            let layout = try superEditor.createSinglePartitionGPTDisk(
                at: dataDiskURL,
                sizeBytes: usableGiB * 1024 * 1024 * 1024,
                partitionName: "userdata",
                gptSectorSize: 4096
            )
            try formatGPTPartitionExt4(diskURL: dataDiskURL, layout: layout, enableQuota: true)
        }
        if !FileManager.default.fileExists(atPath: metadataDiskURL.path) {
            let layout = try superEditor.createSinglePartitionGPTDisk(
                at: metadataDiskURL,
                sizeBytes: 64 * 1024 * 1024,
                partitionName: "metadata",
                gptSectorSize: 4096
            )
            try formatGPTPartitionExt4(diskURL: metadataDiskURL, layout: layout, enableQuota: false)
        }

        let systemImageURL: URL
        if let bakedSysdir = artifacts.bakedSystemDirectoryURL {
            systemImageURL = bakedSysdir.appendingPathComponent("system.img")
        } else {
            systemImageURL = hostEnvironment
                .systemImageDirectory(for: instance.config.apiLevel)
                .appendingPathComponent("system.img")
        }
        guard FileManager.default.fileExists(atPath: systemImageURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: "system.img",
                expectedPath: systemImageURL.path
            )
        }

        let qmpSocketURL = qmpSocketPath(for: instance.id)
        try? FileManager.default.removeItem(at: qmpSocketURL)
        let qmpFrameSocketURL = URL(fileURLWithPath: instance.qmpFrameSocketPath)
        try? FileManager.default.removeItem(at: qmpFrameSocketURL)

        let args = buildQEMUArguments(
            instance: instance,
            profile: profile,
            artifacts: artifacts,
            systemImageURL: systemImageURL,
            dataDiskURL: dataDiskURL,
            swapDiskURL: metadataDiskURL,
            qmpSocketURL: qmpSocketURL
        )

        let logURL = instance.paths.logsDirectory.appendingPathComponent("qemu-hvf.log")
        FileManager.default.createFile(atPath: logURL.path, contents: nil)
        let logHandle: FileHandle
        do {
            logHandle = try FileHandle(forWritingTo: logURL)
        } catch {
            throw MadDroidError.ioFailure(
                path: logURL.path,
                operation: "open_qemu_log",
                reason: error.localizedDescription
            )
        }

        let process = Process()
        process.executableURL = hostEnvironment.qemuSystemAarch64Executable
        process.arguments = args
        process.standardOutput = logHandle
        process.standardError = logHandle

        do {
            try process.run()
        } catch {
            try? logHandle.close()
            throw MadDroidError.ioFailure(
                path: hostEnvironment.qemuSystemAarch64Executable.path,
                operation: "launch_qemu_hvf",
                reason: error.localizedDescription
            )
        }

        runningProcesses[instance.id] = process
        try pidStore.write(pid: process.processIdentifier, in: instance.paths.bundleDirectory)

        var updated = instance
        updated.state = .running
        updated.processIdentifier = process.processIdentifier

        // Wait for guest ADB over TCP (hostfwd 127.0.0.1:<adbPort> -> 192.168.137.15:5555) to become reachable.
        let serial = updated.adbSerial
        try await waitForTCPADBAndBoot(serial: serial, process: process, timeoutSeconds: 90)
        return updated
    }

    public func stop(instance: VirtualMachineInstance) async throws -> VirtualMachineInstance {
        let serial = instance.adbSerial
        _ = runADBQuick(arguments: ["disconnect", serial])

        let qmpSocketURL = qmpSocketPath(for: instance.id)
        if FileManager.default.fileExists(atPath: qmpSocketURL.path) {
            _ = try? qmpClient.execute(command: .quit, socketPath: qmpSocketURL.path)
        }
        try? FileManager.default.removeItem(atPath: instance.qmpFrameSocketPath)

        if let process = runningProcesses.removeValue(forKey: instance.id), process.isRunning {
            let deadline = Date().addingTimeInterval(5.0)
            while process.isRunning && Date() < deadline {
                try await Task.sleep(nanoseconds: 150_000_000)
            }
            if process.isRunning {
                process.terminate()
            }
        } else if let persistedPID = pidStore.readAlivePID(in: instance.paths.bundleDirectory) {
            kill(persistedPID, SIGTERM)
        }
        pidStore.clear(in: instance.paths.bundleDirectory)

        var updated = instance
        updated.state = .stopped
        updated.processIdentifier = nil
        return updated
    }

    public func status(for instance: VirtualMachineInstance) async throws -> VirtualMachineState {
        if let process = runningProcesses[instance.id], process.isRunning {
            return .running
        }
        if pidStore.readAlivePID(in: instance.paths.bundleDirectory) != nil {
            return .running
        }
        return .stopped
    }

    public nonisolated func buildQEMUArguments(
        instance: VirtualMachineInstance,
        profile: DeviceProfile,
        artifacts: KernelArtifactBundle,
        systemImageURL: URL,
        dataDiskURL: URL,
        swapDiskURL: URL,
        qmpSocketURL: URL
    ) -> [String] {
        let kernelLogURL = instance.paths.logsDirectory.appendingPathComponent("kernel.log")
        var cmdlineParts: [String] = [
            "console=ttyAMA0",
            "bootconfig",
            "rcupdate.rcu_expedited=1",
            "androidboot.hardware=\(profile.soc.hardwareName)",
            "androidboot.fstab_suffix=\(profile.soc.hardwareName)",
            "androidboot.boot_devices=4010000000.pcie",
            "androidboot.serialno=\(instance.identity.serialNumber)",
            "androidboot.wificountrycode=\(instance.identity.countryISO.uppercased())",
            "androidboot.verifiedbootstate=green",
            "androidboot.vbmeta.device_state=locked",
            "androidboot.flash.locked=1",
            "androidboot.veritymode=enforcing",
            "androidboot.selinux=enforcing"
        ]
        if let bakedSysdir = artifacts.bakedSystemDirectoryURL {
            let vbParamsURL = bakedSysdir.appendingPathComponent("VerifiedBootParams.textproto")
            if let vbText = try? String(contentsOf: vbParamsURL, encoding: .utf8) {
                for rawLine in vbText.split(separator: "\n") {
                    let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
                    if trimmed.hasPrefix("param: \""), trimmed.hasSuffix("\"") {
                        let inner = String(trimmed.dropFirst("param: \"".count).dropLast())
                        if inner.hasPrefix("androidboot.vbmeta.") {
                            cmdlineParts.append(inner)
                        }
                    }
                }
            }
        }
        let cleanCmdline = cmdlineParts.joined(separator: " ")

        return [
            "-machine", "virt,highmem=on,gic-version=3",
            "-accel", "hvf",
            "-cpu", "host",
            "-smp", String(instance.config.cpuCoreCount),
            "-m", "\(instance.config.ramMegabytes)M",
            "-kernel", artifacts.patchedKernelImageURL.path,
            "-initrd", artifacts.stealthRamdiskURL.path,
            "-dtb", artifacts.deviceTreeBlobURL.path,
            "-append", cleanCmdline,
            "-device", "ufs,id=ufs0,addr=0x4,serial=\(instance.identity.serialNumber)",
            "-drive", "if=none,file=\(systemImageURL.path),format=raw,readonly=on,id=hd0",
            "-device", "ufs-lu,bus=ufs0,lun=0,drive=hd0",
            "-drive", "if=none,file=\(dataDiskURL.path),format=raw,id=hd1",
            "-device", "ufs-lu,bus=ufs0,lun=1,drive=hd1",
            "-drive", "if=none,file=\(swapDiskURL.path),format=raw,id=hd2",
            "-device", "ufs-lu,bus=ufs0,lun=2,drive=hd2",
            "-netdev", "user,id=net0,ipv4=on,ipv6=off,net=192.168.137.0/24,host=192.168.137.1,dns=192.168.137.3,dhcpstart=192.168.137.15,hostfwd=tcp:127.0.0.1:\(instance.config.ports.adbPort)-192.168.137.15:5555,hostfwd=tcp:127.0.0.1:\(instance.directInputPort)-192.168.137.15:5556",
            "-device", "virtio-net-pci,netdev=net0,addr=0x5,mac=\(instance.identity.wifiMACAddress)",
            "-device", "virtio-gpu-pci,addr=0x6,edid=off,xres=\(profile.display.widthPixels),yres=\(profile.display.heightPixels)",
            "-device", "virtio-rng-pci,addr=0x7",
            "-chardev", "socket,id=maddroid.qmp,path=\(qmpSocketURL.path),server=on,wait=off",
            "-mon", "chardev=maddroid.qmp,mode=control",
            "-chardev", "socket,id=maddroid.fbqmp,path=\(instance.qmpFrameSocketPath),server=on,wait=off",
            "-mon", "chardev=maddroid.fbqmp,mode=control",
            "-serial", "file:\(kernelLogURL.path)",
            "-display", "none"
        ]
    }

    private func formatGPTPartitionExt4(
        diskURL: URL,
        layout: SinglePartitionGPTLayout,
        enableQuota: Bool
    ) throws {
        guard let mke2fsURL = hostEnvironment.mke2fsExecutable else {
            throw MadDroidError.missingRequiredBinary(
                binaryName: "mke2fs",
                searchedPath: "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs"
            )
        }
        let blockCount4K = layout.partitionByteSize / 4096
        let features = enableQuota
            ? "^metadata_csum_seed,extents,uninit_bg,dir_index,filetype,quota"
            : "^metadata_csum_seed,extents,uninit_bg,dir_index,filetype"
        let extendedOpts = "offset=\(layout.partitionByteOffset),lazy_itable_init=1,lazy_journal_init=1,nodiscard"
        let args = [
            "-t", "ext4",
            "-b", "4096",
            "-O", features,
            "-E", extendedOpts,
            "-F", "-q",
            diskURL.path,
            String(blockCount4K)
        ]
        let proc = Process()
        proc.executableURL = mke2fsURL
        proc.arguments = args
        proc.standardInput = FileHandle.nullDevice
        let errPipe = Pipe()
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = errPipe
        try proc.run()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else {
            throw MadDroidError.processExecutionFailed(
                executable: mke2fsURL.path,
                arguments: args,
                exitCode: proc.terminationStatus,
                stderr: String(decoding: errData, as: UTF8.self)
            )
        }
    }

    private func waitForTCPADBAndBoot(serial: String, process: Process, timeoutSeconds: Int) async throws {
        let deadline = Date().addingTimeInterval(TimeInterval(timeoutSeconds))
        var adbConnected = false
        while Date() < deadline {
            if !process.isRunning {
                throw MadDroidError.guestCommandFailed(
                    serial: serial,
                    command: "qemu_hvf_boot",
                    reason: "QEMU HVF process terminated unexpectedly with exit code \(process.terminationStatus)"
                )
            }
            if !adbConnected {
                let connOut = runADBQuick(arguments: ["connect", serial])
                if connOut.contains("connected to \(serial)") || connOut.contains("already connected to \(serial)") {
                    adbConnected = true
                }
            }
            if adbConnected {
                let bootVal = runADBQuick(arguments: ["-s", serial, "shell", "getprop sys.boot_completed"])
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if bootVal == "1" {
                    return
                }
                if bootVal.isEmpty || bootVal.contains("offline") || bootVal.contains("not found") {
                    // Refresh stale TCP transport cleanly if adbd restarted during boot transition
                    _ = runADBQuick(arguments: ["disconnect", serial])
                    _ = runADBQuick(arguments: ["connect", serial])
                }
            }
            try await Task.sleep(nanoseconds: 1_500_000_000)
        }
        // Leave VM running if ADB shell is already responsive (e.g. headless bring-up without gfxstream SurfaceFlinger)
        let echoCheck = runADBQuick(arguments: ["-s", serial, "shell", "echo ready"])
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if echoCheck == "ready" {
            return
        }
        throw MadDroidError.guestCommandFailed(
            serial: serial,
            command: "wait_qemu_hvf_boot",
            reason: "CustomQemuHVF guest did not expose ADB on \(serial) within \(timeoutSeconds)s"
        )
    }

    private nonisolated func qmpSocketPath(for vmID: UUID) -> URL {
        // macOS sockaddr_un.sun_path hard-caps UNIX socket paths at 104 bytes.
        let shortID = String(vmID.uuidString.prefix(8)).lowercased()
        return URL(fileURLWithPath: "/tmp/mdq_\(shortID).sock")
    }

    private func runADBQuick(arguments: [String]) -> String {
        let proc = Process()
        proc.executableURL = hostEnvironment.adbExecutable
        proc.arguments = arguments
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let text = String(data: data, encoding: .utf8) {
                return text
            }
            return ""
        } catch {
            return ""
        }
    }
}
