import Foundation
import MadDroidDomain

public struct KernelIdentityTextBuilder: Sendable {
    public init() {}

    public func buildKernelVersionLine(
        profile: DeviceProfile,
        apiLevel: AndroidAPILevel
    ) -> String {
        let rawKernelVersion = KernelReleaseCompatibility.effectiveVersionString(
            profileRelease: profile.soc.kernelRelease,
            profileVersionString: profile.soc.kernelVersionString,
            apiLevel: apiLevel
        )
        let profileBuildIdentity = "(\(profile.build.buildUser)@\(profile.build.buildHost))"
        return rawKernelVersion
            .replacingOccurrences(of: "(kleaf@build-host)", with: profileBuildIdentity)
            .replacingOccurrences(of: "(build-user@build-host)", with: profileBuildIdentity)
    }

    public func buildCleanKernelCmdline(
        profile: DeviceProfile,
        identity: DeviceIdentity
    ) -> String {
        let bootDevice = profile.soc.vendor.ufsBootDevicePath
        let usbController = profile.soc.vendor.usbControllerDeviceName
        let baseband = profile.soc.vendor.basebandType
        let shortBootDevice: String
        if let lastSegment = bootDevice.split(separator: "/").last {
            shortBootDevice = String(lastSegment)
        } else {
            shortBootDevice = bootDevice
        }

        var components: [String] = [
            "rcupdate.rcu_expedited=1",
            "cgroup_disable=pressure",
            "console=null",
            "androidboot.memcg=1",
            "androidboot.hardware=\(profile.soc.bootHardwareName)",
            "androidboot.hardware.platform=\(profile.soc.boardPlatform)",
            "androidboot.boot_devices=\(bootDevice)",
            "androidboot.bootdevice=\(shortBootDevice)",
            "androidboot.usbcontroller=\(usbController)",
            "androidboot.baseband=\(baseband)",
            "androidboot.bootloader=\(profile.build.incremental)",
            "androidboot.serialno=\(identity.serialNumber)",
            "androidboot.verifiedbootstate=green",
            "androidboot.vbmeta.device_state=locked",
            "androidboot.vbmeta.avb_version=1.2",
            "androidboot.vbmeta.hash_alg=sha256",
            "androidboot.flash.locked=1",
            "androidboot.veritymode=enforcing",
            "androidboot.selinux=enforcing",
            "androidboot.first_stage_console=0",
            "loop.max_part=7",
            "swiotlb=noforce",
            "kpti=1"
        ]

        if profile.manufacturer == .samsung {
            let cscCode = resolveSamsungCSCCode(countryISO: identity.countryISO)
            let apSerialHex = deterministicAPSerialHex(serial: identity.serialNumber)
            components.append("androidboot.em.model=\(profile.modelCode)")
            components.append("androidboot.carrierid=\(cscCode)")
            components.append("androidboot.sales_code=\(cscCode)")
            components.append("androidboot.warranty_bit=0")
            components.append("androidboot.ap_serial=\(apSerialHex)")
        }

        return components.joined(separator: " ")
    }

    private func resolveSamsungCSCCode(countryISO: String) -> String {
        switch countryISO.lowercased() {
        case "vn": return "XXV"
        case "us": return "XAA"
        case "kr": return "KOO"
        case "jp": return "SJP"
        case "gb": return "EUX"
        case "de", "fr", "it", "es": return "EUX"
        case "sg": return "XSP"
        case "th": return "THL"
        case "in": return "INS"
        default: return "EUX"
        }
    }

    private func deterministicAPSerialHex(serial: String) -> String {
        var hash: UInt64 = 0xCBF2_9CE4_8422_2325
        for byte in serial.utf8 {
            hash ^= UInt64(byte)
            hash &*= 0x0000_0100_0000_01B3
        }
        return String(format: "0x%016llx", hash)
    }
}
