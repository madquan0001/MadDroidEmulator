import Foundation
import MadDroidDomain
import MadDroidStealth

public struct DeviceTreeSourceGenerator: Sendable {
    private let cpuInfoGenerator: CPUInfoGenerator

    public init(cpuInfoGenerator: CPUInfoGenerator = CPUInfoGenerator()) {
        self.cpuInfoGenerator = cpuInfoGenerator
    }

    public func generateDTS(
        instance: VirtualMachineInstance,
        profile: DeviceProfile
    ) throws -> String {
        let cpuInfoBlock = try cpuInfoGenerator.generate(soc: profile.soc, identity: instance.identity)
        let cleanCmdline = [
            "rcupdate.rcu_expedited=1",
            "androidboot.hardware=\(profile.soc.bootHardwareName)",
            "androidboot.serialno=\(instance.identity.serialNumber)",
            "androidboot.verifiedbootstate=green",
            "androidboot.vbmeta.device_state=locked",
            "androidboot.flash.locked=1",
            "androidboot.veritymode=enforcing",
            "androidboot.boot_devices=soc/1d84000.ufshc",
            "androidboot.selinux=enforcing"
        ].joined(separator: " ")

        let escapedModel = escapeDTS(profile.marketingName)
        let escapedBrand = escapeDTS(profile.manufacturer.rawValue.lowercased())
        let escapedCodename = escapeDTS(profile.codename)
        let escapedPlatform = escapeDTS(profile.soc.boardPlatform)
        let socCompatPrefix = escapeDTS(socVendorCompatiblePrefix(for: profile.soc.vendor))
        let escapedSoCHW = escapeDTS(profile.soc.cpuHardwareLine)
        let escapedRelease = escapeDTS(profile.soc.kernelRelease)
        let escapedVersion = escapeDTS(profile.soc.kernelVersionString)
        let escapedCmdline = escapeDTS(cleanCmdline)
        let escapedTouch = escapeDTS(profile.soc.inputTouchDeviceName)
        let escapedSerial = escapeDTS(instance.identity.serialNumber)
        let escapedCPUBlock = escapeDTS(cpuInfoBlock)

        return """
        /dts-v1/;

        / {
            compatible = "\(escapedBrand),\(escapedCodename)", "\(socCompatPrefix),\(escapedPlatform)";
            model = "\(escapedModel)";
            #address-cells = <2>;
            #size-cells = <2>;

            chosen {
                bootargs = "\(escapedCmdline)";
                maddroid,profile-id = "\(escapeDTS(profile.id))";
                maddroid,soc-hardware = "\(escapedSoCHW)";
                maddroid,kernel-release = "\(escapedRelease)";
                maddroid,kernel-version = "\(escapedVersion)";
                maddroid,clean-cmdline = "\(escapedCmdline)";
                maddroid,touch-name = "\(escapedTouch)";
                maddroid,serial = "\(escapedSerial)";
                maddroid,cpuinfo-block = "\(escapedCPUBlock)";
                maddroid,battery-temp-deci-c = <\(profile.battery.nominalTemperatureDeciCelsius)>;
                maddroid,battery-voltage-mv = <\(profile.battery.nominalVoltageMillivolts)>;
                maddroid,battery-capacity-mah = <\(profile.battery.capacityMah)>;
            };

            firmware {
                android {
                    compatible = "android,firmware";
                    hardware = "\(escapeDTS(profile.soc.hardwareName))";
                    verifiedbootstate = "green";
                    vbmeta {
                        compatible = "android,vbmeta";
                        parts = "vbmeta,boot,system,vendor,product,odm";
                    };
                };
            };
        };
        """
    }

    /// Transforms a live QEMU `-machine virt,highmem=on,gic-version=3,dumpdtb=...` decompiled DTS into
    /// an OEM-clean bootable ARM64 Device Tree: strips `fw-cfg@9020000`, all 32 `virtio_mmio@*` slots,
    /// and `qemu,platform`, replaces root `model`/`compatible` with the device profile, and appends
    /// `/firmware/android` (`compatible = "android,firmware"`, `vbmeta`) while preserving GICv3, CPUs,
    /// RAM, PCIe ECAM, PL011 UART, PL031 RTC, PSCI, and arch timer verbatim.
    public func patchQEMUVirtDTS(
        _ rawDTS: String,
        instance: VirtualMachineInstance,
        profile: DeviceProfile
    ) -> String {
        let escapedModel = escapeDTS(profile.marketingName)
        let escapedBrand = escapeDTS(profile.manufacturer.rawValue.lowercased())
        let escapedCodename = escapeDTS(profile.codename)
        let escapedPlatform = escapeDTS(profile.soc.boardPlatform)
        let socCompatPrefix = escapeDTS(socVendorCompatiblePrefix(for: profile.soc.vendor))
        let escapedHW = escapeDTS(profile.soc.hardwareName)
        let escapedSerial = escapeDTS(instance.identity.serialNumber)

        let lines = rawDTS.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var filtered: [String] = []
        filtered.reserveCapacity(lines.count)

        var skipDepth = 0
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if skipDepth > 0 {
                for ch in line {
                    if ch == "{" { skipDepth += 1 }
                    else if ch == "}" { skipDepth -= 1 }
                }
                continue
            }

            if trimmed.hasPrefix("fw-cfg@") || trimmed.hasPrefix("virtio_mmio@") {
                var depth = 0
                for ch in line {
                    if ch == "{" { depth += 1 }
                    else if ch == "}" { depth -= 1 }
                }
                skipDepth = max(depth, 0)
                continue
            }

            var outLine = line
            if trimmed == "model = \"linux,dummy-virt\";" {
                outLine = "\tmodel = \"\(escapedModel)\";\n\tserial-number = \"\(escapedSerial)\";"
            } else if trimmed == "compatible = \"linux,dummy-virt\";" {
                outLine = "\tcompatible = \"\(escapedBrand),\(escapedCodename)\", \"\(socCompatPrefix),\(escapedPlatform)\";"
            } else if trimmed == "compatible = \"qemu,platform\", \"simple-bus\";" {
                outLine = "\t\tcompatible = \"simple-bus\";"
            } else if trimmed.hasPrefix("platform@c000000 {") {
                outLine = outLine.replacingOccurrences(of: "platform@c000000 {", with: "soc@c000000 {")
            }
            filtered.append(outLine)
        }

        let firmwareBlock = """
        \tfirmware {
        \t\tandroid {
        \t\t\tcompatible = "android,firmware";
        \t\t\thardware = "\(escapedHW)";
        \t\t\tverifiedbootstate = "green";
        \t\t\tvbmeta {
        \t\t\t\tcompatible = "android,vbmeta";
        \t\t\t\tparts = "vbmeta,boot,system,vendor,product,odm";
        \t\t\t};
        \t\t};
        \t};
        """

        if let closingIdx = filtered.lastIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "};" }) {
            filtered.insert(firmwareBlock, at: closingIdx)
        }
        return filtered.joined(separator: "\n")
    }

    private func socVendorCompatiblePrefix(for vendor: SoCVendor) -> String {
        switch vendor {
        case .qualcomm: return "qcom"
        case .googleTensor: return "google"
        case .samsungExynos: return "samsung"
        case .mediaTek: return "mediatek"
        case .arm: return "arm"
        }
    }

    private func escapeDTS(_ input: String) -> String {
        input
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\t", with: "\\t")
    }
}
