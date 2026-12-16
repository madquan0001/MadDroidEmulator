import Foundation
import MadDroidDomain

public struct AOSPConfigIniGenerator: Sendable {
    private static let minimumUserdataPartitionMB: Int = 12288
    private let modemConfigurator: ModemSimulatorConfigurator

    public init(modemConfigurator: ModemSimulatorConfigurator = ModemSimulatorConfigurator()) {
        self.modemConfigurator = modemConfigurator
    }

    public func writeAVDConfiguration(
        instance: VirtualMachineInstance,
        profile: DeviceProfile,
        hostEnvironment: HostEnvironment
    ) throws -> (avdRoot: URL, avdName: String) {
        let systemImageDir = hostEnvironment.systemImageDirectory(for: instance.config.apiLevel)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: systemImageDir.path, isDirectory: &isDir),
              isDir.boolValue else {
            throw MadDroidError.missingRequiredDirectory(
                directoryName: "Android System Image (\(instance.config.apiLevel.rawValue))",
                expectedPath: systemImageDir.path
            )
        }

        let avdName = "maddroid_\(instance.config.id.uuidString.prefix(8).lowercased())"
        let avdHomeRoot = instance.paths.avdDirectory
        let innerAvdDir = avdHomeRoot.appendingPathComponent("\(avdName).avd", isDirectory: true)
        let pointerIniURL = avdHomeRoot.appendingPathComponent("\(avdName).ini")
        let configIniURL = innerAvdDir.appendingPathComponent("config.ini")

        do {
            try FileManager.default.createDirectory(at: innerAvdDir, withIntermediateDirectories: true)
        } catch {
            throw MadDroidError.ioFailure(
                path: innerAvdDir.path,
                operation: "create_inner_avd_dir",
                reason: error.localizedDescription
            )
        }

        // Expose AVD home via a space-free symlink under ~/Library/Caches/MadDroidEmuAVD/
        // because Android Emulator's modem_simulator fails when AVD path contains whitespace ("Application Support").
        let spaceFreeRoot = try ensureSpaceFreeAVDSymlink(
            vmID: instance.config.id,
            realAVDDirectory: avdHomeRoot
        )
        let spaceFreeInnerAvdPath = spaceFreeRoot.appendingPathComponent("\(avdName).avd").path

        let pointerIni = """
        avd.ini.encoding=UTF-8
        path=\(spaceFreeInnerAvdPath)
        path.rel=\(avdName).avd
        target=\(instance.config.apiLevel.rawValue)
        """

        // Decimal retail flash (e.g. 256 GB = 238.4 GiB raw minus OS/super/reserved -> ~222 GiB /data)
        let realisticDataMB = Int(Double(profile.storageGigabytes) * 0.87 * 1024.0)
        let userdataPartitionMB = max(Self.minimumUserdataPartitionMB, realisticDataMB)
        let configIni = """
        AvdId=\(avdName)
        PlayStore.enabled=yes
        abi.type=arm64-v8a
        avd.ini.displayname=\(instance.config.name)
        avd.ini.encoding=UTF-8
        disk.dataPartition.size=\(userdataPartitionMB)M
        fastboot.chosenSnapshotFile=
        fastboot.forceChosenSnapshotBoot=no
        fastboot.forceColdBoot=yes
        fastboot.forceFastBoot=no
        hw.accelerometer=yes
        hw.arc=false
        hw.audioInput=yes
        hw.audioOutput=yes
        hw.battery=yes
        hw.camera.back=emulated
        hw.camera.front=emulated
        hw.cpu.arch=arm64
        hw.cpu.ncore=\(min(8, max(2, instance.config.cpuCoreCount)))
        hw.dPad=no
        hw.device.manufacturer=\(profile.manufacturer.rawValue)
        hw.device.name=\(profile.modelCode)
        hw.gps=yes
        hw.gsmModem=yes
        hw.gpu.enabled=yes
        hw.gpu.mode=\(instance.config.graphicsMode.rawValue)
        hw.gyroscope=yes
        hw.initialOrientation=\(instance.config.orientation == .portrait ? "Portrait" : "Landscape")
        hw.keyboard=yes
        hw.lcd.density=\(instance.config.displayDPI)
        hw.lcd.height=\(instance.config.displayHeight)
        hw.lcd.vsync=\(max(60, profile.display.refreshRateHz))
        hw.lcd.width=\(instance.config.displayWidth)
        hw.mainKeys=no
        hw.ramSize=\(instance.config.ramMegabytes)
        hw.sdCard=yes
        hw.sensors.humidity=no
        hw.sensors.light=yes
        hw.sensors.magnetic_field=yes
        hw.sensors.magnetic_field_uncalibrated=yes
        hw.sensors.orientation=no
        hw.sensors.pressure=yes
        hw.sensors.proximity=yes
        hw.sensors.temperature=no
        hw.trackBall=no
        hw.useext4=yes
        image.sysdir.1=\(instance.config.apiLevel.systemImageRelativePath)/
        runtime.network.latency=none
        runtime.network.speed=full
        sdcard.size=512M
        showDeviceFrame=no
        skin.dynamic=yes
        skin.name=\(instance.config.displayWidth)x\(instance.config.displayHeight)
        tag.display=Google Play
        tag.id=google_apis_playstore
        target=\(instance.config.apiLevel.rawValue)
        vm.heapSize=512
        """

        do {
            try Data((pointerIni + "\n").utf8).write(to: pointerIniURL, options: .atomic)
            try Data((configIni + "\n").utf8).write(to: configIniURL, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(
                path: configIniURL.path,
                operation: "write_avd_ini",
                reason: error.localizedDescription
            )
        }

        // Android Emulator resolves modem_simulator template relative to dirname(-kernel)/data/misc/modem_simulator.
        // Stage our per-VM customized SIM (ICCID, IMSI, Viettel MCC/MNC) under kernelDirectory so Emulator
        // initializes its host modem_simulator with real per-VM SIM identity on first boot.
        try modemConfigurator.stageModemTemplateDirectory(
            targetRootDirectory: instance.paths.kernelDirectory,
            systemImageDirectory: systemImageDir,
            identity: instance.identity
        )

        // Remove any stale empty modem_simulator directory so Android Emulator copies our staged template cleanly.
        let modemDir = innerAvdDir.appendingPathComponent("modem_simulator", isDirectory: true)
        if FileManager.default.fileExists(atPath: modemDir.path) {
            try? FileManager.default.removeItem(at: modemDir)
        }

        return (spaceFreeRoot, avdName)
    }

    private func ensureSpaceFreeAVDSymlink(vmID: UUID, realAVDDirectory: URL) throws -> URL {
        let fm = FileManager.default
        let cachesParent = fm.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Caches/MadDroidEmuAVD", isDirectory: true)
        do {
            try fm.createDirectory(at: cachesParent, withIntermediateDirectories: true)
        } catch {
            throw MadDroidError.ioFailure(
                path: cachesParent.path,
                operation: "create_avd_symlink_dir",
                reason: error.localizedDescription
            )
        }

        let linkURL = cachesParent.appendingPathComponent(vmID.uuidString)
        if fm.fileExists(atPath: linkURL.path) || (try? fm.destinationOfSymbolicLink(atPath: linkURL.path)) != nil {
            do {
                try fm.removeItem(at: linkURL)
            } catch {
                throw MadDroidError.ioFailure(
                    path: linkURL.path,
                    operation: "remove_stale_avd_symlink",
                    reason: error.localizedDescription
                )
            }
        }
        do {
            try fm.createSymbolicLink(at: linkURL, withDestinationURL: realAVDDirectory)
        } catch {
            throw MadDroidError.ioFailure(
                path: linkURL.path,
                operation: "create_avd_symlink",
                reason: error.localizedDescription
            )
        }
        return linkURL
    }
}
