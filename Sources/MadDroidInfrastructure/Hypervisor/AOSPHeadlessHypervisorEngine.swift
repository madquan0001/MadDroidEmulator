import Foundation
import MadDroidDomain

public actor AOSPHeadlessHypervisorEngine: HypervisorEngine {
    public nonisolated let backendKind: HypervisorBackendKind = .aospHeadlessHVF

    private let hostEnvironment: HostEnvironment
    private let guestBridge: GuestBridge
    private let stealthInjector: StealthInjector
    private let telemetrySimulator: TelemetrySimulating
    private let kernelBuilder: KernelBootArtifactBuilding
    private let configGenerator: AOSPConfigIniGenerator
    private let pidStore: RuntimePIDStore
    private var runningProcesses: [UUID: Process] = [:]

    public init(
        hostEnvironment: HostEnvironment,
        guestBridge: GuestBridge,
        stealthInjector: StealthInjector,
        telemetrySimulator: TelemetrySimulating,
        kernelBuilder: KernelBootArtifactBuilding,
        configGenerator: AOSPConfigIniGenerator = AOSPConfigIniGenerator(),
        pidStore: RuntimePIDStore = RuntimePIDStore()
    ) {
        self.hostEnvironment = hostEnvironment
        self.guestBridge = guestBridge
        self.stealthInjector = stealthInjector
        self.telemetrySimulator = telemetrySimulator
        self.kernelBuilder = kernelBuilder
        self.configGenerator = configGenerator
        self.pidStore = pidStore
    }

    public func start(instance: VirtualMachineInstance, profile: DeviceProfile) async throws -> VirtualMachineInstance {
        if let active = runningProcesses[instance.id], active.isRunning {
            throw MadDroidError.invalidVirtualMachineState(
                vmID: instance.id,
                expected: .stopped,
                actual: .running
            )
        }

        try stealthInjector.prepareHostPayload(instance: instance, profile: profile)
        let (avdRoot, avdName) = try configGenerator.writeAVDConfiguration(
            instance: instance,
            profile: profile,
            hostEnvironment: hostEnvironment
        )
        try ensureSparseUserdataPartition(
            avdRoot: avdRoot,
            avdName: avdName,
            profile: profile
        )

        let kernelArtifacts: KernelArtifactBundle?
        if instance.config.stealthLevel == .paranoidKernel {
            kernelArtifacts = try await kernelBuilder.buildBootArtifacts(instance: instance, profile: profile)
        } else {
            kernelArtifacts = nil
        }

        let spaceFreeBakedSysdir: URL?
        if let bakedSysdir = kernelArtifacts?.bakedSystemDirectoryURL {
            spaceFreeBakedSysdir = try ensureSpaceFreeSysdirSymlink(
                vmID: instance.config.id,
                realSysdirDirectory: bakedSysdir
            )
        } else {
            spaceFreeBakedSysdir = nil
        }

        let logFileURL = instance.paths.logsDirectory.appendingPathComponent("emulator.log")
        FileManager.default.createFile(atPath: logFileURL.path, contents: nil)
        let logHandle: FileHandle
        do {
            logHandle = try FileHandle(forWritingTo: logFileURL)
        } catch {
            throw MadDroidError.ioFailure(
                path: logFileURL.path,
                operation: "open_emulator_log",
                reason: error.localizedDescription
            )
        }

        let arguments = buildLaunchArguments(
            avdName: avdName,
            instance: instance,
            profile: profile,
            kernelArtifacts: kernelArtifacts,
            bakedSysdirOverride: spaceFreeBakedSysdir
        )
        let process = Process()
        process.executableURL = hostEnvironment.emulatorExecutable
        process.arguments = arguments

        var env = ProcessInfo.processInfo.environment
        // Strip host proxy variables so QEMU's local gRPC packet-streamer (netsimd Wi-Fi/BT)
        // connects directly to 127.0.0.1 instead of failing through an HTTP proxy.
        for proxyKey in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy", "grpc_proxy"] {
            env.removeValue(forKey: proxyKey)
        }
        env["NO_PROXY"] = "127.0.0.1,localhost,::1"
        env["no_proxy"] = "127.0.0.1,localhost,::1"
        env["ANDROID_SDK_ROOT"] = hostEnvironment.androidSDKRoot.path
        env["ANDROID_HOME"] = hostEnvironment.androidSDKRoot.path
        env["ANDROID_AVD_HOME"] = avdRoot.path
        process.environment = env
        process.standardOutput = logHandle
        process.standardError = logHandle

        do {
            try process.run()
        } catch {
            try? logHandle.close()
            throw MadDroidError.ioFailure(
                path: hostEnvironment.emulatorExecutable.path,
                operation: "launch_emulator",
                reason: error.localizedDescription
            )
        }

        runningProcesses[instance.id] = process
        try pidStore.write(pid: process.processIdentifier, in: instance.paths.bundleDirectory)

        var updated = instance
        updated.state = .booting
        updated.processIdentifier = process.processIdentifier

        do {
            try await waitForBootCheckingProcess(
                process: process,
                serial: updated.adbSerial,
                logFileURL: logFileURL,
                timeoutSeconds: 120
            )
            try await stealthInjector.deployAndActivate(instance: updated, profile: profile)
            try await telemetrySimulator.startSimulation(for: updated, profile: profile)
        } catch {
            if process.isRunning {
                process.terminate()
            }
            runningProcesses.removeValue(forKey: instance.id)
            pidStore.clear(in: instance.paths.bundleDirectory)
            throw error
        }

        updated.state = .running
        return updated
    }

    public func stop(instance: VirtualMachineInstance) async throws -> VirtualMachineInstance {
        await telemetrySimulator.stopSimulation(for: instance)

        if let process = runningProcesses.removeValue(forKey: instance.id), process.isRunning {
            process.terminate()
            let deadline = Date().addingTimeInterval(10.0)
            while process.isRunning && Date() < deadline {
                try await Task.sleep(nanoseconds: 200_000_000)
            }
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
        } else if let persistedPID = pidStore.readAlivePID(in: instance.paths.bundleDirectory) {
            kill(persistedPID, SIGTERM)
            let deadline = Date().addingTimeInterval(10.0)
            while kill(persistedPID, 0) == 0 && Date() < deadline {
                try await Task.sleep(nanoseconds: 200_000_000)
            }
            if kill(persistedPID, 0) == 0 {
                kill(persistedPID, SIGKILL)
            }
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

    public nonisolated func buildLaunchArguments(
        avdName: String,
        instance: VirtualMachineInstance,
        profile: DeviceProfile,
        kernelArtifacts: KernelArtifactBundle?,
        bakedSysdirOverride: URL? = nil
    ) -> [String] {
        let netTopology = VMNetworkTopology(
            instanceID: instance.id,
            countryISO: instance.identity.countryISO,
            backend: instance.config.backend,
            socVendor: profile.soc.vendor
        )
        // Google Android Emulator mach-virt (GICv2) hard-caps SMP vCPUs at 8;
        // customQemuHVF (GICv3) runs full 9-core Tensor / 10-core Exynos topologies.
        let effectiveCores = min(8, max(2, instance.config.cpuCoreCount))
        var args: [String] = [
            "-avd", avdName,
            "-port", String(instance.config.ports.consolePort),
            "-grpc", String(instance.config.ports.grpcPort),
            "-gpu", instance.config.graphicsMode.rawValue,
            "-cores", String(effectiveCores),
            "-memory", String(instance.config.ramMegabytes),
            "-timezone", instance.identity.timezone,
            "-feature", "-VirtioWifi",
            "-network-user-mode-options", netTopology.emulatorRadioUserModeOptions,
            "-dns-server", "1.1.1.1,8.8.8.8",
            "-no-window",
            "-no-boot-anim",
            "-no-snapshot-load",
            "-no-snapshot-save"
        ]

        if let artifacts = kernelArtifacts {
            if let sysdir = bakedSysdirOverride {
                args.append(contentsOf: ["-sysdir", sysdir.path])
            } else if let sysdir = artifacts.bakedSystemDirectoryURL {
                args.append(contentsOf: ["-sysdir", sysdir.path])
            }
            args.append(contentsOf: [
                "-kernel", artifacts.patchedKernelImageURL.path,
                "-ramdisk", artifacts.stealthRamdiskURL.path
            ])
        }

        return args
    }

    private func ensureSpaceFreeSysdirSymlink(vmID: UUID, realSysdirDirectory: URL) throws -> URL {
        let fm = FileManager.default
        let cachesParent = fm.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Caches/MadDroidEmuAVD", isDirectory: true)
        try fm.createDirectory(at: cachesParent, withIntermediateDirectories: true)
        let linkURL = cachesParent.appendingPathComponent("\(vmID.uuidString)_sysdir")
        if fm.fileExists(atPath: linkURL.path) || (try? fm.destinationOfSymbolicLink(atPath: linkURL.path)) != nil {
            try fm.removeItem(at: linkURL)
        }
        try fm.createSymbolicLink(at: linkURL, withDestinationURL: realSysdirDirectory)
        return linkURL
    }

    /// Pre-creates a sparse APFS ext4 `userdata-qemu.img` at full profile storage capacity
    /// (e.g. 256 GiB or 512 GiB while using only ~24 MiB on host APFS) so Android Emulator
    /// skips its non-sparse 1.2x host-free-space check on fresh VMs.
    private func ensureSparseUserdataPartition(
        avdRoot: URL,
        avdName: String,
        profile: DeviceProfile
    ) throws {
        guard let mke2fsURL = hostEnvironment.mke2fsExecutable else {
            return
        }
        let innerAvdDir = avdRoot.appendingPathComponent("\(avdName).avd", isDirectory: true)
        let userdataImg = innerAvdDir.appendingPathComponent("userdata-qemu.img")
        if FileManager.default.fileExists(atPath: userdataImg.path) {
            return
        }
        let sizeMB = max(12288, profile.storageGigabytes * 1024)
        let mke2fsArgs = [
            "-t", "ext4",
            "-b", "4096",
            "-i", "32768",
            "-O", "encrypt,metadata_csum,64bit",
            "-E", "lazy_itable_init=1,lazy_journal_init=1,nodiscard",
            "-F", "-q",
            userdataImg.path,
            "\(sizeMB)M"
        ]
        let proc = Process()
        proc.executableURL = mke2fsURL
        proc.arguments = mke2fsArgs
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
                arguments: mke2fsArgs,
                exitCode: proc.terminationStatus,
                stderr: String(decoding: errData, as: UTF8.self)
            )
        }
    }

    private func waitForBootCheckingProcess(
        process: Process,
        serial: String,
        logFileURL: URL,
        timeoutSeconds: Int
    ) async throws {
        let deadline = Date().addingTimeInterval(TimeInterval(timeoutSeconds))
        while Date() < deadline {
            if !process.isRunning {
                let tailLog = readLogTail(from: logFileURL)
                throw MadDroidError.processExecutionFailed(
                    executable: hostEnvironment.emulatorExecutable.path,
                    arguments: ["-port", serial],
                    exitCode: process.terminationStatus,
                    stderr: tailLog
                )
            }

            if let result = try? await guestBridge.executeShell(serial: serial, command: "getprop sys.boot_completed"),
               result.trimmingCharacters(in: .whitespacesAndNewlines) == "1" {
                return
            }
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }

        let tailLog = readLogTail(from: logFileURL)
        throw MadDroidError.guestCommandFailed(
            serial: serial,
            command: "wait_boot_completed",
            reason: "Android guest did not complete boot within \(timeoutSeconds)s. Emulator log tail:\n\(tailLog)"
        )
    }

    private func readLogTail(from url: URL) -> String {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            return "(unable to read emulator.log)"
        }
        return text.split(separator: "\n").suffix(20).joined(separator: "\n")
    }
}
