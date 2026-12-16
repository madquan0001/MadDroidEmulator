import Foundation
import MadDroidDomain

public struct DeviceProfileValidator: Sendable {
    private static let forbiddenArtifacts: [String] = [
        "goldfish",
        "ranchu",
        "qemu",
        "nemu",
        "sdk_gphone",
        "emulator64",
        "generic_arm64",
        "test-keys",
        "dev-keys",
        "dummy-virt"
    ]

    public init() {}

    public func validate(_ profile: DeviceProfile) throws {
        var violations: [String] = []

        if profile.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            violations.append("profile.id must not be empty")
        }
        if profile.soc.clusters.isEmpty || profile.soc.totalCoreCount <= 0 {
            violations.append("soc.clusters must define at least one CPU core")
        }
        if profile.gpu.vulkanVendorID != profile.gpu.vendor.expectedVulkanVendorID {
            violations.append(
                "gpu.vulkanVendorID (\(profile.gpu.vulkanVendorID)) does not match gpu.vendor '\(profile.gpu.vendor.rawValue)' expected ID (\(profile.gpu.vendor.expectedVulkanVendorID))"
            )
        }
        if profile.display.widthPixels <= 0 || profile.display.heightPixels <= 0 || profile.display.densityDPI <= 0 {
            violations.append("display dimensions and DPI must be strictly positive")
        }
        if profile.build.buildType != "user" || profile.build.buildTags != "release-keys" {
            violations.append("buildType must be 'user' and buildTags must be 'release-keys' for release fidelity")
        }
        if !isValidAndroidFingerprint(profile.build.fingerprint) {
            violations.append("build.fingerprint '\(profile.build.fingerprint)' does not follow Android 6-segment format")
        }

        let requiredOEMPrefix = profile.manufacturer.requiredOEMPropertyPrefix
        let hasOEMPrefix = profile.build.oemProperties.keys.contains { $0.hasPrefix(requiredOEMPrefix) }
        if !hasOEMPrefix {
            violations.append("oemProperties must include at least one key prefixed with '\(requiredOEMPrefix)'")
        }

        if profile.telephony.tacPrefixes.isEmpty {
            violations.append("telephony.tacPrefixes must not be empty")
        }
        for tac in profile.telephony.tacPrefixes {
            if tac.count != 8 || !tac.allSatisfy(\.isNumber) {
                violations.append("invalid 8-digit TAC '\(tac)'")
            }
        }

        if profile.telephony.wifiOUIPrefixes.isEmpty || profile.telephony.bluetoothOUIPrefixes.isEmpty {
            violations.append("Wi-Fi and Bluetooth OUI prefixes must not be empty")
        }
        for oui in profile.telephony.wifiOUIPrefixes + profile.telephony.bluetoothOUIPrefixes {
            if !isValidOUIPrefix(oui) {
                violations.append("invalid IEEE OUI '\(oui)'")
            }
        }

        if profile.telephony.serialLength < profile.telephony.serialPrefix.count + 4 {
            violations.append("serialLength must exceed serialPrefix length by at least 4 characters")
        }

        let inspectedStrings: [String] = [
            profile.marketingName,
            profile.modelCode,
            profile.codename,
            profile.soc.boardPlatform,
            profile.soc.hardwareName,
            profile.soc.bootHardwareName,
            profile.soc.cpuHardwareLine,
            profile.soc.kernelRelease,
            profile.soc.kernelVersionString,
            profile.soc.inputTouchDeviceName,
            profile.gpu.glVendor,
            profile.gpu.glRenderer,
            profile.gpu.vulkanDeviceName,
            profile.build.fingerprint,
            profile.build.buildDescription,
            profile.build.displayID
        ]

        for candidate in inspectedStrings {
            let lowered = candidate.lowercased()
            for forbidden in Self.forbiddenArtifacts where lowered.contains(forbidden) {
                violations.append("forbidden emulator/test artifact '\(forbidden)' detected in '\(candidate)'")
            }
        }

        if !violations.isEmpty {
            throw MadDroidError.invalidDeviceProfile(profileID: profile.id, violations: violations)
        }
    }

    private func isValidAndroidFingerprint(_ fingerprint: String) -> Bool {
        let colonParts = fingerprint.split(separator: ":")
        guard colonParts.count == 3 else { return false }
        let leftSlash = colonParts[0].split(separator: "/")
        let middleSlash = colonParts[1].split(separator: "/")
        let rightSlash = colonParts[2].split(separator: "/")
        return leftSlash.count == 3 && middleSlash.count == 3 && rightSlash.count == 2
    }

    private func isValidOUIPrefix(_ oui: String) -> Bool {
        let octets = oui.split(separator: ":")
        guard octets.count == 3 else { return false }
        return octets.allSatisfy { octet in
            octet.count == 2 && octet.allSatisfy(\.isHexDigit)
        }
    }
}
