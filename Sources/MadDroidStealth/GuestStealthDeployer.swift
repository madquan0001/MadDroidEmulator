import Foundation
import MadDroidDomain

public struct GuestStealthDeployer: StealthInjector {
    private static let remoteStagingDir = "/data/local/tmp/.qti_stage"
    private static let latePhaseReadyPath = "/dev/.qti_ipc/.ready"

    private let hostEnvironment: HostEnvironment
    private let guestBridge: GuestBridge
    private let payloadGenerator: StealthPayloadGenerator

    public init(
        hostEnvironment: HostEnvironment,
        guestBridge: GuestBridge,
        payloadGenerator: StealthPayloadGenerator = StealthPayloadGenerator()
    ) {
        self.hostEnvironment = hostEnvironment
        self.guestBridge = guestBridge
        self.payloadGenerator = payloadGenerator
    }

    public func prepareHostPayload(instance: VirtualMachineInstance, profile: DeviceProfile) throws {
        _ = try payloadGenerator.generatePayload(instance: instance, profile: profile)
    }

    public func deployAndActivate(instance: VirtualMachineInstance, profile: DeviceProfile) async throws {
        let files = try payloadGenerator.generatePayload(instance: instance, profile: profile)
        let nativeDir = hostEnvironment.guestNativeBinariesDirectory

        let requiredNativeBinaries: [(fileName: String, remoteName: String)] = [
            ("maddroid-stealthd", "maddroid-stealthd"),
            ("maddroid-audit", "maddroid-audit"),
            ("libVkLayer_maddroid_spoof.so", "libVkLayer_maddroid_spoof.so"),
            ("libEGL_maddroid_shim.so", "libEGL_maddroid_shim.so")
        ]

        for binary in requiredNativeBinaries {
            let localURL = nativeDir.appendingPathComponent(binary.fileName)
            guard FileManager.default.isExecutableFile(atPath: localURL.path)
                    || FileManager.default.fileExists(atPath: localURL.path) else {
                throw MadDroidError.missingRequiredBinary(
                    binaryName: binary.fileName,
                    searchedPath: localURL.path
                )
            }
        }

        let serial = instance.adbSerial

        if instance.config.stealthLevel == .paranoidKernel {
            // In paranoid_kernel mode all 4 phases (fs/early/net/late) execute directly from ramdisk;
            // leave zero staging binaries or configs behind in /data/local/tmp.
            try await waitForRamdiskStealthCompletion(instance: instance)
        } else {
            _ = try await guestBridge.executeShell(serial: serial, command: "mkdir -p \(Self.remoteStagingDir)")

            let payloadUploads: [(URL, String)] = [
                (files.propsFile, "\(Self.remoteStagingDir)/props.env"),
                (files.cpuInfoFile, "\(Self.remoteStagingDir)/cpuinfo.fake"),
                (files.versionFile, "\(Self.remoteStagingDir)/version.fake"),
                (files.cmdlineFile, "\(Self.remoteStagingDir)/cmdline.fake"),
                (files.gpuSpoofFile, "\(Self.remoteStagingDir)/gpu_spoof.json"),
                (files.telephonySpoofFile, "\(Self.remoteStagingDir)/telephony_spoof.json"),
                (files.networkSpoofFile, "\(Self.remoteStagingDir)/network_spoof.json"),
                (files.sensorSpoofFile, "\(Self.remoteStagingDir)/sensor_spoof.tsv"),
                (files.featuresXMLFile, "\(Self.remoteStagingDir)/maddroid_device_features.xml"),
                (files.auditExpectationFile, "\(Self.remoteStagingDir)/audit_expected.json")
            ]

            for (localURL, remotePath) in payloadUploads {
                try await guestBridge.pushFile(serial: serial, localURL: localURL, remotePath: remotePath)
            }

            for binary in requiredNativeBinaries {
                let localURL = nativeDir.appendingPathComponent(binary.fileName)
                try await guestBridge.pushFile(
                    serial: serial,
                    localURL: localURL,
                    remotePath: "\(Self.remoteStagingDir)/\(binary.remoteName)"
                )
            }

            _ = try await guestBridge.executeShell(
                serial: serial,
                command: "chmod 755 \(Self.remoteStagingDir)/maddroid-stealthd \(Self.remoteStagingDir)/maddroid-audit"
            )

            let activationCommand = "\(Self.remoteStagingDir)/maddroid-stealthd --dir \(Self.remoteStagingDir) --level \(instance.config.stealthLevel.rawValue) --phase all"
            let output = try await guestBridge.executeShell(serial: serial, command: activationCommand)
            if output.contains("FATAL:") {
                throw MadDroidError.stealthDeploymentFailed(
                    vmID: instance.id,
                    stage: "activate_stealthd",
                    reason: output
                )
            }
            _ = try? await guestBridge.executeShell(serial: serial, command: "rm -rf \(Self.remoteStagingDir)")
        }

        // Apply display resolution & density matching exact physical device specification
        _ = try await guestBridge.executeShell(
            serial: serial,
            command: "wm size \(profile.display.widthPixels)x\(profile.display.heightPixels) && wm density \(profile.display.densityDPI)"
        )

        // Apply authentic real-phone Android Settings (eliminating emulator INT_MAX timeout & boot_count=1)
        let settingsCmd = [
            "settings put secure android_id \(instance.identity.androidID)",
            "settings put secure install_non_market_apps 0",
            "settings put global device_name '\(profile.marketingName)'",
            "settings put global stay_on_while_plugged_in 0",
            "settings put global boot_count 17",
            "settings put global verifier_verify_adb_installs 1",
            "settings put system screen_off_timeout 60000",
            "rm -rf /data/local/tmp/.studio",
            "logcat -c"
        ].joined(separator: " && ")
        _ = try await guestBridge.executeShell(serial: serial, command: settingsCmd)
    }

    private func waitForRamdiskStealthCompletion(instance: VirtualMachineInstance) async throws {
        let serial = instance.adbSerial
        let deadline = Date().addingTimeInterval(15.0)
        let expectedSerial = instance.identity.serialNumber

        while Date() < deadline {
            if let probe = try? await guestBridge.executeShell(
                serial: serial,
                command: "if [ -f \(Self.latePhaseReadyPath) ]; then cat \(Self.latePhaseReadyPath); else echo \"$(getprop ro.serialno)|$(getprop ro.kernel.qemu)\"; fi"
            ) {
                let trimmed = probe.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed == "1" || trimmed == "\(expectedSerial)|" || trimmed == "\(expectedSerial)|0" {
                    return
                }
            }
            try await Task.sleep(nanoseconds: 500_000_000)
        }

        throw MadDroidError.stealthDeploymentFailed(
            vmID: instance.id,
            stage: "ramdisk_early_late_init",
            reason: "Paranoid kernel stealth late-init did not complete within 15s."
        )
    }
}
