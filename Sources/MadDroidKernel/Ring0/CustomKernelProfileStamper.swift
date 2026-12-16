import Foundation
import MadDroidDomain
import MadDroidStealth

public enum CustomKernelStampOutcome: Sendable, Equatable {
    case stamped(offset: Int, structSize: Int, clusterCount: Int)
    case notCustomMadDroidKernel
}

/// Stamps the per-VM `struct maddroid_profile_v5` binary descriptor embedded inside
/// MadDroidEmu's custom compiled Linux 6.1 ARM64 GKI kernel (`maddroid_gki61_arm64_Image.gz`).
/// Works identically for every existing and future `DeviceProfile` without kernel recompilation.
public struct CustomKernelProfileStamper: Sendable {
    public static let signature = Data("MADDROID_PROF_V5".utf8)
    public static let magic: UInt32 = 0x3550_444D
    public static let version: UInt32 = 5
    public static let expectedStructSize: Int = 2452

    // Clear Apple M2/M3/M4 host-only ARM64 AT_HWCAP2 bits:
    // strips SME* (bits 23..30), EBF16/SVE_EBF16 (32..33), SVE2* (1..6, 9..12), and AFP/RPRES/WFXT
    // (bits 20, 21, 31) so Apple Silicon AFP-without-SVE2 is never exposed in AT_HWCAP2 / /proc/cpuinfo.
    private static let armv92HWCAP2ClearMask: UInt64 = 0x0000_0003_FFB0_1E7E
    private static let legacyHWCAP2ClearMask: UInt64 = 0x0000_0003_FFB0_1E7E

    private let topologyBuilder: CPUClusterTopologyBuilder

    public init(topologyBuilder: CPUClusterTopologyBuilder = CPUClusterTopologyBuilder()) {
        self.topologyBuilder = topologyBuilder
    }

    public func containsProfileDescriptor(in uncompressedKernel: Data) -> Bool {
        uncompressedKernel.range(of: Self.signature) != nil
    }

    public func stampProfile(
        into uncompressedKernel: inout Data,
        profile: DeviceProfile,
        identity: DeviceIdentity,
        apiLevel: AndroidAPILevel,
        maxVirtualCPUs: Int = 12
    ) throws -> CustomKernelStampOutcome {
        guard let sigRange = uncompressedKernel.range(of: Self.signature) else {
            return .notCustomMadDroidKernel
        }
        let base = sigRange.lowerBound
        guard base + Self.expectedStructSize <= uncompressedKernel.count else {
            throw MadDroidError.invalidConfiguration(
                field: "maddroid_profile_v5",
                reason: "Descriptor signature truncated near end of kernel image"
            )
        }

        let foundMagic = try ARM64InstructionEncoder.readUInt32LE(from: uncompressedKernel, at: base + 16)
        let foundVersion = try ARM64InstructionEncoder.readUInt32LE(from: uncompressedKernel, at: base + 20)
        let foundStructSize = Int(try ARM64InstructionEncoder.readUInt32LE(from: uncompressedKernel, at: base + 28))
        guard foundMagic == Self.magic,
              foundVersion == Self.version,
              foundStructSize == Self.expectedStructSize else {
            throw MadDroidError.invalidConfiguration(
                field: "maddroid_profile_v5",
                reason: "ABI mismatch: magic=0x\(String(foundMagic, radix: 16)) ver=\(foundVersion) size=\(foundStructSize) expected=\(Self.expectedStructSize)"
            )
        }

        let rawCores = try topologyBuilder.buildCoreTopologies(for: profile)
        let targetLimit = min(12, max(2, maxVirtualCPUs))
        // When a hypervisor caps vCPUs below profile core count (e.g., 9-core Tensor G3 on 8-core mach-virt),
        // preserve EVERY cluster including the prime core by trimming excess cores from the largest non-prime cluster.
        var cores = rawCores
        while cores.count > targetLimit {
            let maxClusterIdx: Int
            if let highestCluster = cores.map(\.clusterIndex).max() {
                maxClusterIdx = highestCluster
            } else {
                maxClusterIdx = 0
            }
            var countsByCluster: [Int: Int] = [:]
            for c in cores { countsByCluster[c.clusterIndex, default: 0] += 1 }
            let candidateCluster: Int
            if let nonPrime = countsByCluster
                .filter({ $0.key < maxClusterIdx && $0.value > 1 })
                .max(by: { lhs, rhs in lhs.value < rhs.value || (lhs.value == rhs.value && lhs.key < rhs.key) }) {
                candidateCluster = nonPrime.key
            } else if let largest = countsByCluster.max(by: { $0.value < $1.value }) {
                candidateCluster = largest.key
            } else {
                candidateCluster = 0
            }
            if let dropIndex = cores.lastIndex(where: { $0.clusterIndex == candidateCluster }) {
                cores.remove(at: dropIndex)
            } else {
                cores.removeLast()
            }
        }
        let cpuCount = cores.count

        // Group cores by clusterIndex to build authentic multi-cluster CPUFreq policies
        var clusterMasks: [UInt32] = Array(repeating: 0, count: 4)
        var clusterOPPs: [[UInt32]] = Array(repeating: [], count: 4)
        var maxClusterID = 0
        for (logicalIdx, core) in cores.enumerated() {
            let cid = min(3, max(0, core.clusterIndex))
            maxClusterID = max(maxClusterID, cid)
            clusterMasks[cid] |= (1 << UInt32(logicalIdx))
            if clusterOPPs[cid].isEmpty {
                clusterOPPs[cid] = Array(core.availableFreqsKHz.prefix(16).map { UInt32(max(0, $0)) })
            }
        }
        let clusterCount = max(1, maxClusterID + 1)

        let effectiveRelease = KernelReleaseCompatibility.effectiveUTSRelease(
            profileRelease: profile.soc.kernelRelease,
            apiLevel: apiLevel
        )
        let effectiveVersion = KernelReleaseCompatibility.effectiveVersionString(
            profileRelease: profile.soc.kernelRelease,
            profileVersionString: profile.soc.kernelVersionString,
            apiLevel: apiLevel
        )
        let bannerComponents = try KernelBannerComponents(
            kernelRelease: effectiveRelease,
            kernelVersionString: effectiveVersion
        )

        let cleanCmdline = buildCleanVerifiedBootCmdline(profile: profile, identity: identity)
        let cpufreqDriver = deriveCPUFreqDriverName(for: profile.soc.vendor)
        let battPlatform = deriveBatteryPlatformName(for: profile.soc.vendor)
        let touchVendor = parseHexUInt16(profile.manufacturer.usbVendorIDHex, fallback: 0x04E8)
        let touchProduct: UInt16 = 0x1001
        let oemProcVersion = sanitizeKernelBuildHost(
            bannerComponents.fullLinuxBanner,
            manufacturer: profile.manufacturer
        )
        let bogomipsX100 = deriveBogoMipsX100(for: profile.soc.vendor)
        let gpuMaxClkMHz = deriveGPUMaxClockMHz(for: profile.gpu)
        let gpuMinClkMHz: UInt32 = 220

        var buf = Data(repeating: 0, count: Self.expectedStructSize)
        buf.replaceSubrange(0..<16, with: Self.signature)
        writeUInt32LE(Self.magic, into: &buf, at: 16)
        writeUInt32LE(Self.version, into: &buf, at: 20)
        writeUInt32LE(1, into: &buf, at: 24) // enabled = 1
        writeUInt32LE(UInt32(Self.expectedStructSize), into: &buf, at: 28)

        writeUInt32LE(UInt32(cpuCount), into: &buf, at: 32)
        writeUInt32LE(UInt32(clusterCount), into: &buf, at: 36)
        writeUInt32LE(8, into: &buf, at: 40) // thermal_zone_count = 8
        writeUInt32LE(bogomipsX100, into: &buf, at: 44)

        let isARMv92 = cores.contains { core in
            let part = (core.midrEL1Value >> 4) & 0xFFF
            return part == 0xD80 || part == 0xD81 || part == 0xD82
        }
        let hwcap2ClearMask = isARMv92 ? Self.armv92HWCAP2ClearMask : Self.legacyHWCAP2ClearMask
        writeUInt64LE(hwcap2ClearMask, into: &buf, at: 48)
        writeUInt64LE(UInt64.random(in: 1...UInt64.max), into: &buf, at: 56)

        writeCString(effectiveRelease, into: &buf, at: 64, capacity: 65)
        writeCString(bannerComponents.utsVersionTimestamp, into: &buf, at: 129, capacity: 65)
        writeCString(oemProcVersion, into: &buf, at: 200, capacity: 256)
        writeCString(cleanCmdline, into: &buf, at: 456, capacity: 1024)
        writeCString(profile.soc.cpuHardwareLine, into: &buf, at: 1480, capacity: 96)
        writeCString(cpufreqDriver, into: &buf, at: 1576, capacity: 32)
        writeCString(battPlatform, into: &buf, at: 1608, capacity: 48)
        writeCString(profile.soc.inputTouchDeviceName, into: &buf, at: 1656, capacity: 48)
        writeUInt16LE(touchVendor, into: &buf, at: 1704)
        writeUInt16LE(touchProduct, into: &buf, at: 1706)
        writeUInt32LE(gpuMaxClkMHz, into: &buf, at: 1708)

        for idx in 0..<cpuCount {
            let core = cores[idx]
            let midr = UInt32(truncatingIfNeeded: core.midrEL1Value)
            writeUInt32LE(midr, into: &buf, at: 1712 + idx * 4)
            writeUInt32LE(UInt32(core.capacity), into: &buf, at: 1760 + idx * 4)
            buf[1808 + idx] = UInt8(min(3, max(0, core.clusterIndex)))
        }

        // clusters[4] at offset 1820 (88 bytes each)
        for cid in 0..<clusterCount {
            let cBase = 1820 + cid * 88
            let opps = clusterOPPs[cid]
            let minF: UInt32
            if let first = opps.first {
                minF = first
            } else {
                minF = 307_200
            }
            let maxF: UInt32
            if let last = opps.last {
                maxF = last
            } else {
                maxF = 2_265_600
            }
            let initF = opps.isEmpty ? minF : opps[min(opps.count - 1, opps.count / 2)]
            writeUInt32LE(clusterMasks[cid], into: &buf, at: cBase + 0)
            writeUInt32LE(UInt32(opps.count), into: &buf, at: cBase + 4)
            writeUInt32LE(minF, into: &buf, at: cBase + 8)
            writeUInt32LE(maxF, into: &buf, at: cBase + 12)
            writeUInt32LE(initF, into: &buf, at: cBase + 16)
            writeUInt32LE(0, into: &buf, at: cBase + 20)
            for (oIdx, freq) in opps.enumerated() {
                writeUInt32LE(freq, into: &buf, at: cBase + 24 + oIdx * 4)
            }
        }

        // Battery physics at offset 2172 (24 bytes)
        writeUInt32LE(UInt32(max(2000, profile.battery.capacityMah)), into: &buf, at: 2172)
        writeUInt32LE(UInt32(max(3600, profile.battery.nominalVoltageMillivolts)), into: &buf, at: 2176)
        writeUInt32LE(UInt32(bitPattern: Int32(profile.battery.nominalTemperatureDeciCelsius)), into: &buf, at: 2180)
        writeUInt32LE(UInt32(min(98, max(20, profile.battery.initialPercent))), into: &buf, at: 2184)
        writeUInt32LE(27, into: &buf, at: 2188)
        writeUInt32LE(gpuMinClkMHz, into: &buf, at: 2192)

        // 8 realistic SoC-aligned hardware thermal zones at offset 2196 (32 bytes each)
        let zones: [(String, Int32, UInt32)]
        switch profile.soc.vendor {
        case .googleTensor:
            zones = [
                ("VIRTUAL-SKIN", 30_600, 450),
                ("LITTLE", 34_400, 1_100),
                ("MID", 36_500, 1_500),
                ("BIG", 37_800, 1_800),
                ("G3D", 33_100, 900),
                ("s2mpg14-pmic", 31_300, 350),
                ("quiet_therm", 30_000, 300),
                ("disp_therm", 30_400, 350)
            ]
        case .samsungExynos:
            zones = [
                ("skin-therm", 30_700, 450),
                ("LITTLE", 34_500, 1_100),
                ("MID", 36_400, 1_500),
                ("BIG", 37_900, 1_800),
                ("G3D", 33_200, 900),
                ("s2mps26-pmic", 31_400, 350),
                ("quiet-therm", 30_100, 300),
                ("disp-therm", 30_500, 350)
            ]
        case .mediaTek:
            zones = [
                ("skin_therm", 30_700, 450),
                ("cpu-0-0", 34_500, 1_100),
                ("cpu-0-1", 34_800, 1_200),
                ("cpu-1-0", 36_600, 1_500),
                ("cpu-1-1", 37_500, 1_800),
                ("gpuss-0", 33_100, 900),
                ("mt6363-pmic", 31_300, 350),
                ("quiet_therm", 30_000, 300)
            ]
        case .qualcomm, .arm:
            zones = [
                ("skin-therm", 30_800, 450),
                ("cpu-0-0", 34_600, 1_200),
                ("cpu-0-1", 34_900, 1_200),
                ("cpu-1-0", 36_800, 1_600),
                ("cpu-1-1", 37_400, 1_800),
                ("gpuss-0", 33_200, 900),
                ("pm8550-tz", 31_400, 350),
                ("quiet-therm", 30_100, 300)
            ]
        }
        for (zIdx, zone) in zones.enumerated() {
            let zBase = 2196 + zIdx * 32
            writeCString(zone.0, into: &buf, at: zBase, capacity: 24)
            writeUInt32LE(UInt32(bitPattern: zone.1), into: &buf, at: zBase + 24)
            writeUInt32LE(zone.2, into: &buf, at: zBase + 28)
        }

        uncompressedKernel.replaceSubrange(base..<(base + Self.expectedStructSize), with: buf)
        return .stamped(offset: base, structSize: Self.expectedStructSize, clusterCount: clusterCount)
    }

    private func buildCleanVerifiedBootCmdline(profile: DeviceProfile, identity: DeviceIdentity) -> String {
        let bootDevice: String
        let consoleDev: String
        switch profile.soc.vendor {
        case .qualcomm:
            bootDevice = "1d84000.ufshc"
            consoleDev = "ttyMSM0"
        case .samsungExynos:
            bootDevice = "13120000.ufs"
            consoleDev = "ttySAC0"
        case .mediaTek:
            bootDevice = "11270000.ufshci"
            consoleDev = "ttyS0"
        case .googleTensor:
            bootDevice = "13200000.ufs"
            consoleDev = "ttySAC0"
        case .arm:
            bootDevice = "1d84000.ufshc"
            consoleDev = "ttyMSM0"
        }
        var parts: [String] = [
            "console=\(consoleDev),115200n8",
            "androidboot.hardware=\(profile.soc.hardwareName)",
            "androidboot.bootdevice=\(bootDevice)",
            "androidboot.serialno=\(identity.serialNumber)",
            "androidboot.verifiedbootstate=green",
            "androidboot.vbmeta.device_state=locked",
            "androidboot.flash.locked=1"
        ]
        if profile.manufacturer == .samsung {
            parts.append("androidboot.warranty_bit=0")
        }
        parts.append("androidboot.selinux=enforcing")
        return parts.joined(separator: " ")
    }

    private func deriveCPUFreqDriverName(for vendor: SoCVendor) -> String {
        switch vendor {
        case .qualcomm: return "qcom-cpufreq-hw"
        case .samsungExynos: return "exynos-cpufreq"
        case .mediaTek: return "mtk-cpufreq-hw"
        case .googleTensor: return "gs-cpufreq-hw"
        case .arm: return "scmi-cpufreq"
        }
    }

    private func deriveBatteryPlatformName(for vendor: SoCVendor) -> String {
        switch vendor {
        case .qualcomm: return "c440000.qcom,spmi"
        case .samsungExynos: return "14200000.s2mps26-pmic"
        case .mediaTek: return "1000d000.mt6363-pmic"
        case .googleTensor: return "10440000.s2mpg14-pmic"
        case .arm: return "c440000.qcom,spmi"
        }
    }

    private func deriveBogoMipsX100(for vendor: SoCVendor) -> UInt32 {
        switch vendor {
        case .qualcomm: return 3840
        case .mediaTek: return 5200
        case .samsungExynos: return 4800
        case .googleTensor: return 4800
        case .arm: return 3840
        }
    }

    private func deriveGPUMaxClockMHz(for gpu: GPUSpecification) -> UInt32 {
        let lower = gpu.glRenderer.lowercased()
        if lower.contains("750") || lower.contains("830") { return 1000 }
        if lower.contains("740") { return 680 }
        return 850
    }

    private func sanitizeKernelBuildHost(_ banner: String, manufacturer: DeviceManufacturer) -> String {
        let oemHost: String
        switch manufacturer {
        case .samsung: oemHost = "(dpi@SWDJ9217)"
        case .xiaomi: oemHost = "(builder@mi-kernel-01)"
        case .sony: oemHost = "(BuildUser@BuildHost)"
        case .google: oemHost = "(android-build@abfarm-us-west1-c-0042)"
        case .onePlus, .oppo: oemHost = "(root@dg02-pool05-kvm)"
        case .huawei: oemHost = "(test@huawei)"
        }
        return banner
            .replacingOccurrences(of: "(kleaf@build-host)", with: oemHost)
            .replacingOccurrences(of: "(build-user@build-host)", with: oemHost)
    }

    private func parseHexUInt32(_ text: String, fallback: UInt32) -> UInt32 {
        let clean = text.hasPrefix("0x") || text.hasPrefix("0X") ? String(text.dropFirst(2)) : text
        if let parsed = UInt32(clean, radix: 16) {
            return parsed
        }
        return fallback
    }

    private func parseHexUInt16(_ text: String, fallback: UInt16) -> UInt16 {
        let clean = text.hasPrefix("0x") || text.hasPrefix("0X") ? String(text.dropFirst(2)) : text
        if let parsed = UInt16(clean, radix: 16) {
            return parsed
        }
        return fallback
    }

    private func writeCString(_ value: String, into data: inout Data, at offset: Int, capacity: Int) {
        let utf8 = Data(value.utf8.prefix(max(0, capacity - 1)))
        data.replaceSubrange(offset..<(offset + utf8.count), with: utf8)
        data[offset + utf8.count] = 0
    }

    private func writeUInt16LE(_ value: UInt16, into data: inout Data, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
    }

    private func writeUInt32LE(_ value: UInt32, into data: inout Data, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
        data[offset + 2] = UInt8((value >> 16) & 0xFF)
        data[offset + 3] = UInt8((value >> 24) & 0xFF)
    }

    private func writeUInt64LE(_ value: UInt64, into data: inout Data, at offset: Int) {
        for i in 0..<8 {
            data[offset + i] = UInt8((value >> UInt64(i * 8)) & 0xFF)
        }
    }
}
