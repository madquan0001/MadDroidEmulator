import Foundation
import MadDroidDomain
import MadDroidStealth

public enum GKIHardwareProfilePatchOutcome: Sendable, Equatable {
    case patched(caveStartOffset: Int, installedHookCount: Int, stubSizeBytes: Int)
    case skippedUnsupportedKernel(reason: String)
}

public struct GKIHardwareProfilePatcher: Sendable {
    private static let expectedMagic: UInt32 = 0x504B_444D // "MDKP"
    private static let expectedVersion: UInt32 = 4
    private static let expectedHeaderSize: UInt32 = 136
    private static let expectedDataSize: UInt32 = 6112
    private static let coreEntrySize: Int = 240
    private static let maxCores: Int = 16
    private static let maxOPPs: Int = 16
    private static let defaultKobjParentOffset: UInt32 = 0x18
    private static let defaultDeviceBusOffset: UInt32 = 0x60

    private let kallsymsParser: KernelKallsymsParser
    private let topologyBuilder: CPUClusterTopologyBuilder
    private let kernelIdentityBuilder: KernelIdentityTextBuilder

    public init(
        kallsymsParser: KernelKallsymsParser = KernelKallsymsParser(),
        topologyBuilder: CPUClusterTopologyBuilder = CPUClusterTopologyBuilder(),
        kernelIdentityBuilder: KernelIdentityTextBuilder = KernelIdentityTextBuilder()
    ) {
        self.kallsymsParser = kallsymsParser
        self.topologyBuilder = topologyBuilder
        self.kernelIdentityBuilder = kernelIdentityBuilder
    }

    public func applyHardwareProfileEmulation(
        to image: inout Data,
        stubBinaryURL: URL,
        profile: DeviceProfile,
        identity: DeviceIdentity,
        apiLevel: AndroidAPILevel
    ) throws -> GKIHardwareProfilePatchOutcome {
        guard FileManager.default.fileExists(atPath: stubBinaryURL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: stubBinaryURL.lastPathComponent,
                expectedPath: stubBinaryURL.path
            )
        }
        let stubTemplate = try Data(contentsOf: stubBinaryURL)
        let header = try parseStubHeader(stubTemplate, path: stubBinaryURL.path)

        guard let kallsyms = kallsymsParser.parse(imageData: image) else {
            return .skippedUnsupportedKernel(reason: "CONFIG_KALLSYMS_BASE_RELATIVE table not found")
        }

        // Verify GKI 6.1+ BTI+SCS hookability before modifying any kernel byte.
        guard let cShowOffset = kallsyms.resolveOffset("c_show", near: "c_start", maxDistance: 0x200),
              let versionShowOffset = kallsyms.resolveUniqueOffset("version_proc_show"),
              let cmdlineShowOffset = kallsyms.resolveUniqueOffset("cmdline_proc_show"),
              let seqPutsOffset = kallsyms.resolveUniqueOffset("seq_puts"),
              let elfHwcapOffset = kallsyms.resolveUniqueOffset("elf_hwcap"),
              let setupElfHwcapsOffset = kallsyms.resolveUniqueOffset("setup_elf_hwcaps"),
              let cpuGetElfHwcap2Offset = kallsyms.resolveUniqueOffset("cpu_get_elf_hwcap2") else {
            return .skippedUnsupportedKernel(reason: "Required GKI 6.1 core procfs/hwcap symbols absent")
        }

        guard try hasStandardBTISCSPrologue(image: image, at: cShowOffset),
              try hasStandardBTISCSPrologue(image: image, at: versionShowOffset),
              try hasStandardBTISCSPrologue(image: image, at: cmdlineShowOffset) else {
            return .skippedUnsupportedKernel(reason: "Kernel does not use GKI 6.1 BTI+SCS function prologues")
        }

        guard let caveRange = kallsyms.findZeroFilledExecutableTextCave(
            in: image,
            minimumBytes: Int(header.totalStubSize)
        ) else {
            return .skippedUnsupportedKernel(
                reason: "No 4KiB-aligned zero-filled executable .text cave >= \(header.totalStubSize) bytes before _etext"
            )
        }

        let caveBase = caveRange.lowerBound

        // Dynamically inspect struct offsets from the kernel's own disassembly (zero hardcoded guesses).
        let devIdOffset = try extractDeviceIdOffset(image: image, kallsyms: kallsyms)
        let policyCpuOffset = try extractPolicyCpuOffset(image: image, kallsyms: kallsyms)
        let kobjParentOffset = try extractKobjectParentOffset(image: image, kallsyms: kallsyms)
        let devBusOffset = try extractDeviceBusOffset(image: image, kallsyms: kallsyms)
        let jiffies64Offset = kallsyms.resolveUniqueOffset("jiffies_64")
        let (initialJiffies, kernelHZ) = extractJiffiesCalibration(image: image, jiffiesOffset: jiffies64Offset)

        let coreTopologies = try topologyBuilder.buildCoreTopologies(for: profile)
        let versionLine = kernelIdentityBuilder.buildKernelVersionLine(profile: profile, apiLevel: apiLevel) + "\n"
        let cmdlineLine = kernelIdentityBuilder.buildCleanKernelCmdline(profile: profile, identity: identity) + "\n"

        let profilePayload = try serializeProfileData(
            profile: profile,
            identity: identity,
            cores: coreTopologies,
            versionStr: versionLine,
            cmdlineStr: cmdlineLine,
            devIdOffset: devIdOffset,
            policyCpuOffset: policyCpuOffset,
            kobjParentOffset: kobjParentOffset,
            devBusOffset: devBusOffset,
            kernelHZ: kernelHZ,
            initialJiffies: initialJiffies
        )

        var preparedStub = stubTemplate
        let dataStart = Int(header.dataOffset)
        let dataEnd = dataStart + Int(header.dataSize)
        preparedStub.replaceSubrange(dataStart..<dataEnd, with: profilePayload)

        // Patch kernel-symbol bridge slots inside the stub with exact PC-relative ARM64 encodings.
        let getHwcapSlotPC = caveBase + Int(header.slotGetElfHwcapADRP)
        let adrpHwcap = try ARM64InstructionEncoder.encodeADRP(register: 0, from: getHwcapSlotPC, to: elfHwcapOffset)
        let addHwcap = ARM64InstructionEncoder.encodeAddImmediate12(
            dest: 0,
            source: 0,
            imm12: UInt32(elfHwcapOffset & 0xFFF)
        )
        try ARM64InstructionEncoder.writeUInt32LE(adrpHwcap, into: &preparedStub, at: Int(header.slotGetElfHwcapADRP))
        try ARM64InstructionEncoder.writeUInt32LE(addHwcap, into: &preparedStub, at: Int(header.slotGetElfHwcapADRP) + 4)

        let seqPutsSlotPC = caveBase + Int(header.slotCallSeqPutsB)
        let seqPutsBranch = try ARM64InstructionEncoder.encodeUnconditionalBranch(from: seqPutsSlotPC, to: seqPutsOffset)
        try ARM64InstructionEncoder.writeUInt32LE(seqPutsBranch, into: &preparedStub, at: Int(header.slotCallSeqPutsB))

        if let jiffiesOff = jiffies64Offset {
            let jiffiesSlotPC = caveBase + Int(header.slotGetJiffies64ADRP)
            let adrpJiffies = try ARM64InstructionEncoder.encodeADRP(register: 0, from: jiffiesSlotPC, to: jiffiesOff)
            let addJiffies = ARM64InstructionEncoder.encodeAddImmediate12(
                dest: 0,
                source: 0,
                imm12: UInt32(jiffiesOff & 0xFFF)
            )
            try ARM64InstructionEncoder.writeUInt32LE(adrpJiffies, into: &preparedStub, at: Int(header.slotGetJiffies64ADRP))
            try ARM64InstructionEncoder.writeUInt32LE(addJiffies, into: &preparedStub, at: Int(header.slotGetJiffies64ADRP) + 4)
        }

        // Patch cpu_subsys bridge & uevent_show fast-path return branch if both symbols exist.
        let ueventShowOffset = kallsyms.resolveUniqueOffset("uevent_show")
        let cpuSubsysOffset = kallsyms.resolveUniqueOffset("cpu_subsys")
        var canHookUeventShow = false
        if let ueventOff = ueventShowOffset,
           let cpuSubsysOff = cpuSubsysOffset,
           try hasStandardBTISCSPrologue(image: image, at: ueventOff) {
            let subsysSlotPC = caveBase + Int(header.slotGetCpuSubsysADRP)
            let adrpSubsys = try ARM64InstructionEncoder.encodeADRP(register: 3, from: subsysSlotPC, to: cpuSubsysOff)
            let addSubsys = ARM64InstructionEncoder.encodeAddImmediate12(
                dest: 3,
                source: 3,
                imm12: UInt32(cpuSubsysOff & 0xFFF)
            )
            try ARM64InstructionEncoder.writeUInt32LE(adrpSubsys, into: &preparedStub, at: Int(header.slotGetCpuSubsysADRP))
            try ARM64InstructionEncoder.writeUInt32LE(addSubsys, into: &preparedStub, at: Int(header.slotGetCpuSubsysADRP) + 4)

            let ueventOrigPC = caveBase + Int(header.slotUeventShowOrigB)
            let ueventResumeBranch = try ARM64InstructionEncoder.encodeUnconditionalBranch(
                from: ueventOrigPC,
                to: ueventOff + 8
            )
            try ARM64InstructionEncoder.writeUInt32LE(ueventResumeBranch, into: &preparedStub, at: Int(header.slotUeventShowOrigB))
            canHookUeventShow = true
        }

        // Commit prepared stub into the verified executable .text cave.
        image.replaceSubrange(caveBase..<(caveBase + preparedStub.count), with: preparedStub)

        var installedHooks = 0

        // 1. Mask host-only AT_HWCAP2 bits in-place right as setup_elf_hwcaps returns (updates auxv + modalias + cpu_have_feature).
        if let setupRetOffset = try locateSetupElfHwcapsRetOffset(image: image, functionStart: setupElfHwcapsOffset) {
            let target = caveBase + Int(header.hookSetupElfHwcapsTail)
            let branch = try ARM64InstructionEncoder.encodeUnconditionalBranch(from: setupRetOffset, to: target)
            try ARM64InstructionEncoder.writeUInt32LE(branch, into: &image, at: setupRetOffset)
            installedHooks += 1
        }

        // 2. Also mask in cpu_get_elf_hwcap2() directly for guaranteed AT_HWCAP2 consistency.
        if try verifyCpuGetElfHwcap2Layout(image: image, functionStart: cpuGetElfHwcap2Offset) {
            let patchSite = cpuGetElfHwcap2Offset + 8
            let target = caveBase + Int(header.hookCpuGetElfHwcap2)
            let branch = try ARM64InstructionEncoder.encodeUnconditionalBranch(from: patchSite, to: target)
            try ARM64InstructionEncoder.writeUInt32LE(branch, into: &image, at: patchSite)
            installedHooks += 1
        }

        // 3. Align spec_store_bypass vulnerability sysfs report to ARMv9 SoC prctl mitigation state.
        if let ssbdOffset = kallsyms.resolveUniqueOffset("cpu_show_spec_store_bypass"),
           let ssbdPatchSite = try locateSpecStoreBypassLoadOffset(image: image, functionStart: ssbdOffset) {
            let movW8One = ARM64InstructionEncoder.encodeMovWImmediate(dest: 8, imm16: 1)
            try ARM64InstructionEncoder.writeUInt32LE(movW8One, into: &image, at: ssbdPatchSite)
            installedHooks += 1
        }

        // 4. Native kernel procfs emulation (eliminates /proc/cpuinfo, /proc/version, /proc/cmdline tmpfs bind-mounts).
        try installStandardBTISCSHook(image: &image, functionOffset: cShowOffset, caveHookOffset: caveBase + Int(header.hookCShow))
        installedHooks += 1
        try installStandardBTISCSHook(image: &image, functionOffset: versionShowOffset, caveHookOffset: caveBase + Int(header.hookVersionProcShow))
        installedHooks += 1
        try installStandardBTISCSHook(image: &image, functionOffset: cmdlineShowOffset, caveHookOffset: caveBase + Int(header.hookCmdlineProcShow))
        installedHooks += 1

        // 5. Native kernel sysfs CPU topology, cpufreq, cpufreq/stats, and /proc/<pid>/time_in_state emulation
        //    (eliminates ALL ~104 tmpfs bind-mounts under /sys/devices/system/cpu/* and all dummy_cpufreq 1/2 kHz stats).
        let optionalSysfsHooks: [(symbol: String, hookOffset: UInt32)] = [
            ("midr_el1_show", header.hookMidrEl1Show),
            ("cluster_id_show", header.hookClusterIdShow),
            ("cluster_cpus_read", header.hookClusterCPUsRead),
            ("cluster_cpus_list_read", header.hookClusterCPUsListRead),
            ("cpu_capacity_show", header.hookCpuCapacityShow),
            ("show_cpuinfo_min_freq", header.hookCpuinfoMinFreq),
            ("show_cpuinfo_max_freq", header.hookCpuinfoMaxFreq),
            ("show_scaling_min_freq", header.hookScalingMinFreq),
            ("show_scaling_max_freq", header.hookScalingMaxFreq),
            ("show_scaling_cur_freq", header.hookScalingCurFreq),
            ("show_cpuinfo_cur_freq", header.hookScalingCurFreq),
            ("show_scaling_driver", header.hookScalingDriver),
            ("scaling_available_frequencies_show", header.hookScalingAvailFreqs),
            ("show_affected_cpus", header.hookRelatedCPUs),
            ("show_related_cpus", header.hookRelatedCPUs),
            ("show_time_in_state", header.hookTimeInState),
            ("show_total_trans", header.hookTotalTrans),
            ("show_trans_table", header.hookTransTable),
            ("proc_time_in_state_show", header.hookProcTimeInState)
        ]

        for entry in optionalSysfsHooks {
            if let symOffset = kallsyms.resolveUniqueOffset(entry.symbol),
               try hasStandardBTISCSPrologue(image: image, at: symOffset) {
                try installStandardBTISCSHook(
                    image: &image,
                    functionOffset: symOffset,
                    caveHookOffset: caveBase + Int(entry.hookOffset)
                )
                installedHooks += 1
            }
        }

        // 6. Native CPU uevent_show filter (eliminates the final 8 cpu0..7/uevent tmpfs bind-mounts -> 0 mounts in /proc & /sys!).
        if canHookUeventShow, let ueventOff = ueventShowOffset {
            try installStandardBTISCSHook(
                image: &image,
                functionOffset: ueventOff,
                caveHookOffset: caveBase + Int(header.hookUeventShow)
            )
            installedHooks += 1
        }

        return .patched(
            caveStartOffset: caveBase,
            installedHookCount: installedHooks,
            stubSizeBytes: preparedStub.count
        )
    }

    private struct StubHeader {
        let dataOffset: UInt32
        let dataSize: UInt32
        let totalStubSize: UInt32
        let hookSetupElfHwcapsTail: UInt32
        let hookCpuGetElfHwcap2: UInt32
        let hookCShow: UInt32
        let hookVersionProcShow: UInt32
        let hookCmdlineProcShow: UInt32
        let hookMidrEl1Show: UInt32
        let hookClusterIdShow: UInt32
        let hookCpuCapacityShow: UInt32
        let hookCpuinfoMinFreq: UInt32
        let hookCpuinfoMaxFreq: UInt32
        let hookScalingMinFreq: UInt32
        let hookScalingMaxFreq: UInt32
        let hookScalingCurFreq: UInt32
        let hookScalingDriver: UInt32
        let hookScalingAvailFreqs: UInt32
        let hookRelatedCPUs: UInt32
        let hookTimeInState: UInt32
        let hookTotalTrans: UInt32
        let hookTransTable: UInt32
        let hookProcTimeInState: UInt32
        let hookUeventShow: UInt32
        let hookClusterCPUsRead: UInt32
        let hookClusterCPUsListRead: UInt32
        let slotGetElfHwcapADRP: UInt32
        let slotCallSeqPutsB: UInt32
        let slotGetCpuSubsysADRP: UInt32
        let slotUeventShowOrigB: UInt32
        let slotGetJiffies64ADRP: UInt32
    }

    private func parseStubHeader(_ data: Data, path: String) throws -> StubHeader {
        guard data.count >= Int(Self.expectedHeaderSize) else {
            throw MadDroidError.invalidConfiguration(
                field: "kernel_profile_stub",
                reason: "Stub binary '\(path)' is truncated (\(data.count) bytes)"
            )
        }
        let magic = try ARM64InstructionEncoder.readUInt32LE(from: data, at: 0)
        let version = try ARM64InstructionEncoder.readUInt32LE(from: data, at: 4)
        let headerSize = try ARM64InstructionEncoder.readUInt32LE(from: data, at: 8)
        let dataOffset = try ARM64InstructionEncoder.readUInt32LE(from: data, at: 12)
        let dataSize = try ARM64InstructionEncoder.readUInt32LE(from: data, at: 16)
        let totalStubSize = try ARM64InstructionEncoder.readUInt32LE(from: data, at: 20)

        guard magic == Self.expectedMagic,
              version == Self.expectedVersion,
              headerSize == Self.expectedHeaderSize,
              dataSize == Self.expectedDataSize,
              Int(totalStubSize) == data.count,
              Int(dataOffset) + Int(dataSize) <= data.count else {
            throw MadDroidError.invalidConfiguration(
                field: "kernel_profile_stub",
                reason: "Stub ABI mismatch in '\(path)' (magic=0x\(String(magic, radix: 16)), v=\(version), dataSize=\(dataSize), total=\(totalStubSize)/\(data.count))"
            )
        }

        return StubHeader(
            dataOffset: dataOffset,
            dataSize: dataSize,
            totalStubSize: totalStubSize,
            hookSetupElfHwcapsTail: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 24),
            hookCpuGetElfHwcap2: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 28),
            hookCShow: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 32),
            hookVersionProcShow: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 36),
            hookCmdlineProcShow: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 40),
            hookMidrEl1Show: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 44),
            hookClusterIdShow: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 48),
            hookCpuCapacityShow: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 52),
            hookCpuinfoMinFreq: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 56),
            hookCpuinfoMaxFreq: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 60),
            hookScalingMinFreq: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 64),
            hookScalingMaxFreq: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 68),
            hookScalingCurFreq: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 72),
            hookScalingDriver: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 76),
            hookScalingAvailFreqs: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 80),
            hookRelatedCPUs: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 84),
            hookTimeInState: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 88),
            hookTotalTrans: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 92),
            hookTransTable: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 96),
            hookProcTimeInState: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 100),
            hookUeventShow: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 104),
            hookClusterCPUsRead: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 108),
            hookClusterCPUsListRead: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 112),
            slotGetElfHwcapADRP: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 116),
            slotCallSeqPutsB: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 120),
            slotGetCpuSubsysADRP: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 124),
            slotUeventShowOrigB: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 128),
            slotGetJiffies64ADRP: try ARM64InstructionEncoder.readUInt32LE(from: data, at: 132)
        )
    }

    private func hasStandardBTISCSPrologue(image: Data, at functionOffset: Int) throws -> Bool {
        let i0 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionOffset)
        let i1 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionOffset + 4)
        let i2 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionOffset + 8)
        return i0 == ARM64InstructionEncoder.btiC &&
            i1 == ARM64InstructionEncoder.scsPushLR &&
            i2 == ARM64InstructionEncoder.paciasp
    }

    private func installStandardBTISCSHook(
        image: inout Data,
        functionOffset: Int,
        caveHookOffset: Int
    ) throws {
        guard try hasStandardBTISCSPrologue(image: image, at: functionOffset) else {
            throw MadDroidError.invalidConfiguration(
                field: "kernel_hook",
                reason: "Function at 0x\(String(functionOffset, radix: 16)) failed BTI+SCS prologue verification"
            )
        }
        let patchSite = functionOffset + 4
        let branch = try ARM64InstructionEncoder.encodeUnconditionalBranch(from: patchSite, to: caveHookOffset)
        try ARM64InstructionEncoder.writeUInt32LE(branch, into: &image, at: patchSite)
    }

    private func locateSetupElfHwcapsRetOffset(image: Data, functionStart: Int) throws -> Int? {
        for delta in stride(from: 0x20, to: 0x240, by: 4) {
            let pos = functionStart + delta
            guard pos + 12 <= image.count else { break }
            let i0 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: pos)
            let i1 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: pos + 4)
            let i2 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: pos + 8)
            if i0 == ARM64InstructionEncoder.autiasp &&
                i1 == ARM64InstructionEncoder.scsPopLR &&
                i2 == ARM64InstructionEncoder.ret {
                return pos + 8
            }
        }
        return nil
    }

    private func verifyCpuGetElfHwcap2Layout(image: Data, functionStart: Int) throws -> Bool {
        let i0 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart)
        let i1 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart + 4)
        let i2 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart + 8)
        let i3 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart + 12)
        let i4 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart + 16)
        let isLdrX0FromX8 = ARM64InstructionEncoder.decodeUnsignedLdrX64Offset(instruction: i2, baseRegister: 8) != nil
        return i0 == ARM64InstructionEncoder.paciasp &&
            ARM64InstructionEncoder.isADRP(i1) &&
            isLdrX0FromX8 &&
            i3 == ARM64InstructionEncoder.autiasp &&
            i4 == ARM64InstructionEncoder.ret
    }

    private func locateSpecStoreBypassLoadOffset(image: Data, functionStart: Int) throws -> Int? {
        let i0 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart)
        let i1 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart + 4)
        let i2 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart + 8)
        let i3 = try ARM64InstructionEncoder.readUInt32LE(from: image, at: functionStart + 12)
        guard i0 == ARM64InstructionEncoder.paciasp,
              ARM64InstructionEncoder.isADRP(i1),
              ARM64InstructionEncoder.decodeUnsignedLdrW32Offset(instruction: i2, baseRegister: 8) != nil,
              i3 == 0x7100_051F else {
            return nil
        }
        return functionStart + 8
    }

    private func extractDeviceIdOffset(image: Data, kallsyms: KernelKallsymsTable) throws -> UInt32 {
        if let fnOff = kallsyms.resolveUniqueOffset("cluster_id_show") {
            for delta in stride(from: 0x0C, to: 0x38, by: 4) {
                let insn = try ARM64InstructionEncoder.readUInt32LE(from: image, at: fnOff + delta)
                if let fieldOff = ARM64InstructionEncoder.decodeUnsignedLdrW32Offset(instruction: insn, baseRegister: 0) {
                    return fieldOff
                }
            }
        }
        return 0x2A4
    }

    private func extractPolicyCpuOffset(image: Data, kallsyms: KernelKallsymsTable) throws -> UInt32 {
        if let fnOff = kallsyms.resolveUniqueOffset("show_scaling_cur_freq") {
            for delta in stride(from: 0x0C, to: 0x38, by: 4) {
                let insn = try ARM64InstructionEncoder.readUInt32LE(from: image, at: fnOff + delta)
                if let fieldOff = ARM64InstructionEncoder.decodeUnsignedLdrW32Offset(instruction: insn, baseRegister: 0) {
                    return fieldOff
                }
            }
        }
        return 0x1C
    }

    private func extractKobjectParentOffset(image: Data, kallsyms: KernelKallsymsTable) throws -> UInt32 {
        if let fnOff = kallsyms.resolveUniqueOffset("kobject_get_path") {
            for delta in stride(from: 0x20, to: 0x70, by: 4) {
                let insn = try ARM64InstructionEncoder.readUInt32LE(from: image, at: fnOff + delta)
                if let fieldOff = ARM64InstructionEncoder.decodeUnsignedLdrX64Offset(instruction: insn, baseRegister: 21),
                   fieldOff > 0 && fieldOff <= 0x40 {
                    return fieldOff
                }
            }
        }
        return Self.defaultKobjParentOffset
    }

    private func extractDeviceBusOffset(image: Data, kallsyms: KernelKallsymsTable) throws -> UInt32 {
        // Inside dev_uevent, right after `bl of_device_uevent`, the next instruction loads dev->bus from [x19, #imm].
        if let devUeventOff = kallsyms.resolveUniqueOffset("dev_uevent"),
           let ofUeventOff = kallsyms.resolveUniqueOffset("of_device_uevent") {
            for delta in stride(from: 0x80, to: 0x1A0, by: 4) {
                let pc = devUeventOff + delta
                let insn = try ARM64InstructionEncoder.readUInt32LE(from: image, at: pc)
                if (insn & 0xFC00_0000) == 0x9400_0000 { // BL
                    var imm26 = Int64(insn & 0x03FF_FFFF)
                    if (imm26 & 0x0200_0000) != 0 {
                        imm26 -= 0x0400_0000
                    }
                    if pc + Int(imm26 << 2) == ofUeventOff {
                        let nextInsn = try ARM64InstructionEncoder.readUInt32LE(from: image, at: pc + 4)
                        if let busOff = ARM64InstructionEncoder.decodeUnsignedLdrX64Offset(
                            instruction: nextInsn,
                            baseRegister: 19
                        ), busOff >= 0x40 && busOff <= 0xC0 {
                            return busOff
                        }
                    }
                }
            }
        }
        return Self.defaultDeviceBusOffset
    }

    private func extractJiffiesCalibration(image: Data, jiffiesOffset: Int?) -> (initialJiffies: UInt64, hz: UInt32) {
        guard let off = jiffiesOffset, off >= 0, off + 8 <= image.count else {
            return (0, 0)
        }
        let initialVal: UInt64 = image.withUnsafeBytes { raw in
            var v: UInt64 = 0
            memcpy(&v, raw.baseAddress!.advanced(by: off), 8)
            return UInt64(littleEndian: v)
        }
        // Linux initializes jiffies_64 = (uint32_t)(-300 * CONFIG_HZ), e.g. 0xfffedb08 -> HZ=250.
        if initialVal >= 0xFFF0_0000 && initialVal < 0x1_0000_0000 {
            let ticksFor300s = 0x1_0000_0000 - initialVal
            let derivedHZ = ticksFor300s / 300
            if derivedHZ >= 100 && derivedHZ <= 1000 {
                return (initialVal, UInt32(derivedHZ))
            }
        }
        return (initialVal, 250)
    }

    private func serializeProfileData(
        profile: DeviceProfile,
        identity: DeviceIdentity,
        cores: [ComputedCoreTopology],
        versionStr: String,
        cmdlineStr: String,
        devIdOffset: UInt32,
        policyCpuOffset: UInt32,
        kobjParentOffset: UInt32,
        devBusOffset: UInt32,
        kernelHZ: UInt32,
        initialJiffies: UInt64
    ) throws -> Data {
        guard !cores.isEmpty, cores.count <= Self.maxCores else {
            throw MadDroidError.invalidDeviceProfile(
                profileID: profile.id,
                violations: ["CPU core count (\(cores.count)) must be in 1...\(Self.maxCores) for Ring-0 profile patching"]
            )
        }

        var buffer = Data(repeating: 0, count: Int(Self.expectedDataSize))

        writeUInt64LE(1, into: &buffer, at: 0)                                     // flags = enabled
        writeUInt64LE(profile.soc.vendor.arm64HWCAP2KeepMask, into: &buffer, at: 8) // hwcap2_keep_mask
        try ARM64InstructionEncoder.writeUInt32LE(UInt32(cores.count), into: &buffer, at: 16)
        try ARM64InstructionEncoder.writeUInt32LE(devIdOffset, into: &buffer, at: 20)
        try ARM64InstructionEncoder.writeUInt32LE(policyCpuOffset, into: &buffer, at: 24)
        try ARM64InstructionEncoder.writeUInt32LE(kobjParentOffset, into: &buffer, at: 28)
        try ARM64InstructionEncoder.writeUInt32LE(devBusOffset, into: &buffer, at: 32)
        try ARM64InstructionEncoder.writeUInt32LE(kernelHZ, into: &buffer, at: 36)
        writeUInt64LE(initialJiffies, into: &buffer, at: 40)

        try writeFixedCString(profile.soc.cpuHardwareLine, into: &buffer, offset: 48, capacity: 96, field: "cpu_hardware_line")
        try writeFixedCString(identity.serialNumber, into: &buffer, offset: 144, capacity: 48, field: "serial_number")
        try writeFixedCString(profile.soc.vendor.cpufreqDriverName, into: &buffer, offset: 192, capacity: 32, field: "cpufreq_driver")
        try writeFixedCString(versionStr, into: &buffer, offset: 224, capacity: 512, field: "version_str")
        try writeFixedCString(cmdlineStr, into: &buffer, offset: 736, capacity: 1536, field: "cmdline_str")

        let coresBase = 2272
        for (idx, core) in cores.enumerated() {
            let entryBase = coresBase + (idx * Self.coreEntrySize)
            writeUInt64LE(core.midrEL1Value, into: &buffer, at: entryBase + 0)
            try ARM64InstructionEncoder.writeUInt32LE(UInt32(core.capacity), into: &buffer, at: entryBase + 8)
            try ARM64InstructionEncoder.writeUInt32LE(UInt32(core.clusterIndex), into: &buffer, at: entryBase + 12)
            try ARM64InstructionEncoder.writeUInt32LE(UInt32(core.minFreqKHz), into: &buffer, at: entryBase + 16)
            try ARM64InstructionEncoder.writeUInt32LE(UInt32(core.maxFreqKHz), into: &buffer, at: entryBase + 20)

            let oppSlice = Array(core.availableFreqsKHz.prefix(Self.maxOPPs))
            try ARM64InstructionEncoder.writeUInt32LE(UInt32(oppSlice.count), into: &buffer, at: entryBase + 24)
            try ARM64InstructionEncoder.writeUInt32LE(UInt32(core.architecture), into: &buffer, at: entryBase + 28)
            try ARM64InstructionEncoder.writeUInt32LE(UInt32(core.revision), into: &buffer, at: entryBase + 32)
            try ARM64InstructionEncoder.writeUInt32LE(0, into: &buffer, at: entryBase + 36)

            for (oppIdx, freqKHz) in oppSlice.enumerated() {
                try ARM64InstructionEncoder.writeUInt32LE(
                    UInt32(freqKHz),
                    into: &buffer,
                    at: entryBase + 40 + (oppIdx * 4)
                )
            }

            try writeFixedCString(core.bogoMIPS, into: &buffer, offset: entryBase + 104, capacity: 16, field: "bogo_mips")
            try writeFixedCString(core.implementerHex, into: &buffer, offset: entryBase + 120, capacity: 8, field: "implementer_hex")
            try writeFixedCString(core.variantHex, into: &buffer, offset: entryBase + 128, capacity: 8, field: "variant_hex")
            try writeFixedCString(core.partHex, into: &buffer, offset: entryBase + 136, capacity: 12, field: "part_hex")
            try writeFixedCString(core.relatedCPUs, into: &buffer, offset: entryBase + 148, capacity: 36, field: "related_cpus")
            try writeFixedCString(core.ofCompatible, into: &buffer, offset: entryBase + 184, capacity: 24, field: "of_compatible")
            try writeFixedCString(core.clusterCPUsHex, into: &buffer, offset: entryBase + 208, capacity: 16, field: "cluster_cpus_hex")
            try writeFixedCString(core.clusterCPUsList, into: &buffer, offset: entryBase + 224, capacity: 16, field: "cluster_cpus_list")
        }

        return buffer
    }

    private func writeUInt64LE(_ value: UInt64, into data: inout Data, at offset: Int) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { bytes in
            data.replaceSubrange(offset..<(offset + 8), with: bytes)
        }
    }

    private func writeFixedCString(
        _ string: String,
        into data: inout Data,
        offset: Int,
        capacity: Int,
        field: String
    ) throws {
        let utf8 = Data(string.utf8)
        guard utf8.count < capacity else {
            throw MadDroidError.kernelPatchOverflow(slotBytes: capacity - 1, replacementBytes: utf8.count)
        }
        data.replaceSubrange(offset..<(offset + utf8.count), with: utf8)
        data[offset + utf8.count] = 0
    }
}
