import Foundation

/// Deterministically neutralizes emulator-specific C/C++ symbol names inside ELF64 AArch64
/// dynamic symbol tables (`.dynstr` / `.dynsym`) while preserving exact ABI linkability:
/// - Applies strictly equal-length token substitutions so `.dynstr` size and every `st_name`
///   offset remain unchanged (preserving `.dynstr` suffix-sharing and section offsets).
/// - Protects `.dynamic` `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, and `DT_RUNPATH` entries.
/// - Whenever any exported/hashed symbol (`index >= symoffset`) changes, stably sorts
///   `.dynsym[symoffset..<nsyms]` by `gnuHash(newName) % nbuckets`, remaps `.gnu.version`,
///   standard `SHT_RELA` (`.rela.plt`/`.rela.dyn`), and Android `APS2` packed relocations
///   (`SHT_ANDROID_RELA`, updating both `sh_size` and `DT_ANDROID_RELASZ`), and rebuilds the
///   64-bit `.gnu.hash` Bloom filter, buckets, and chains in-place.
public struct ELF64DynamicSymbolScrubber: Sendable {
    public struct ScrubResult: Sendable, Equatable {
        public let renamedSymbols: Int
        public let rebuiltHashTables: Bool
        public let modified: Bool
    }

    private struct SectionHeader {
        let index: Int
        let headerOffset: Int
        let type: UInt32
        let offset: Int
        let size: Int
        let link: Int
        let entSize: Int
    }

    private struct PackedRelocation: Equatable {
        let offset: Int64
        let info: Int64
        let addend: Int64
    }

    private static let shtRela: UInt32 = 4
    private static let shtHash: UInt32 = 5
    private static let shtDynamic: UInt32 = 6
    private static let shtDynsym: UInt32 = 11
    private static let shtAndroidRela: UInt32 = 0x6000_0002
    private static let shtGnuHash: UInt32 = 0x6FFF_FFF6
    private static let shtGnuVersym: UInt32 = 0x6FFF_FFFF

    private static let dtNeeded: Int64 = 1
    private static let dtSoname: Int64 = 14
    private static let dtRpath: Int64 = 15
    private static let dtRunpath: Int64 = 29
    private static let dtAndroidRelasz: Int64 = 0x6000_0012

    // AOSP bionic/linker/linker_reloc_iterators.h APS2 group flags
    private static let aps2GroupedByInfo: Int64 = 1
    private static let aps2GroupedByOffsetDelta: Int64 = 2
    private static let aps2GroupedByAddend: Int64 = 4
    private static let aps2GroupHasAddend: Int64 = 8

    /// Strictly equal-length token substitutions applied uniformly across producer and consumer
    /// vendor ELFs so every inter-library symbol reference remains 100% consistent.
    public static let defaultSymbolTokens: [(String, String)] = [
        ("setBoundTransformFeedbackBuffersDirtyForHostMap", "setBoundTransformFeedbackBuffersDirtyForGslView"),
        ("rcFlushWindowColorBufferAsyncWithFrameNumber", "gslFlushSurfaceColorBufSubmitWithFrameNumber"),
        ("setBoundShaderStorageBuffersDirtyForHostMap", "setBoundShaderStorageBuffersDirtyForGslView"),
        ("setBoundAtomicCounterBuffersDirtyForHostMap", "setBoundAtomicCounterBuffersDirtyForGslView"),
        ("updateHostTexture2DBindingsFromProgramData", "updateAdrenoTex2DBindingsFromProgramShader"),
        ("queryHasSharedSlotsHostMemoryAllocator", "queryHasSharedSlotsGslMemoryAllocCache"),
        ("39GoldfishAddressSpaceHostMemoryAllocator", "39KgslIommuDeviceHardwareMemoryAllocState"),
        ("setBoundPixelPackBufferDirtyForHostMap", "setBoundPixelPackBufferDirtyForGslView"),
        ("queryAndSetHostSideTracingSupport", "queryAndSetGslTraceSupportEnabled"),
        ("33GoldfishAddressSpaceBlockProvider", "33KgslIommuMemoryBlockAllocProvider"),
        ("33GoldfishAddressSpaceSubdeviceType", "33KgslIommuMemoryBlockSubdeviceType"),
        ("AddressSpaceHostMemoryAllocator", "AddressSpaceGslMemoryAllocImplX"),
        ("renderControl_encoder_context_t", "adrenoGslCtrl_encoder_context_t"),
        ("renderControl_client_context_t", "adrenoGslCtrl_client_context_t"),
        ("queryAndSetHostCompositionImpl", "queryAndSetHwCompositionNative"),
        ("rcFlushWindowColorBufferAsync", "gslFlushSurfaceColorBufSubmit"),
        ("rcSetColorBufferVulkanMode2", "gslSetSurfaceVulkanModeCfg2"),
        ("VirtioGpuAddressSpaceStream", "QtiKgslHardwareCommandQueue"),
        ("25GoldfishAddressSpaceBlock", "25KgslIommuMemoryBlockAlloc"),
        ("5guest19CreateHealthMonitor", "5adren19CreateHealthMonitor"),
        ("updateHostTexture2DBinding", "updateAdrenoTex2DBindState"),
        ("rcSetColorBufferVulkanMode", "gslSetSurfaceVulkanModeCfg"),
        ("rcGetFBDisplayActiveConfig", "gslQueryDisplayActiveState"),
        ("rcGetHostExtensionsString", "gslGetHwExtensionsStrList"),
        ("rcComposeAsyncWithoutPost", "gslComposeAsyncDirectOnly"),
        ("rcFlushWindowColorBuffer", "gslFlushSurfaceColorSync"),
        ("goldfish_dma_guest_paddr", "adreno_dma_alloc_gpuaddr"),
        ("doEmulatedDescriptorCopy", "doHardwareDescriptorCopy"),
        ("ExtendedRCEncoderContext", "ExtendedGslCmdContextExt"),
        ("shouldSkipHostMapBuffer", "shouldSkipGslMappedBufs"),
        ("goldfish_address_space", "kgsl_iommu_addr_region"),
        ("rcSelectChecksumHelper", "gsSelectChecksumHelper"),
        ("virtgpu_address_space", "kgsl_iommu_addr_space"),
        ("5guest13HealthMonitor", "5adren13HealthMonitor"),
        ("setBufferHostMapDirty", "setBufferGslMapStates"),
        ("isBufferHostMapDirty", "isBufferGslMapStates"),
        ("rcComposeWithoutPost", "gslComposeDirectOnly"),
        ("queryHostExtensions", "queryGslExtFeatures"),
        ("EmulatorFeatureInfo", "AdrenoHwFeatureInfo"),
        ("AddressSpaceStream", "AdrenoGslCmdStream"),
        ("hostSupportsVulkan", "hwSupportsVulkanV1"),
        ("onHostMappedBuffer", "onGslMappedSurface"),
        ("16ScopedTraceGuest", "16ScopedTraceAdren"),
        ("16TracingMuxerFake", "16TracingMuxerImpl"),
        ("VulkanStreamGuest", "VulkanStreamAdren"),
        ("getHostDriverCaps", "getGslDriverSpecs"),
        ("transferFromHost", "transferFromVram"),
        ("HostConnection", "AdrenoGslState"),
        ("HostDriverCaps", "GslDriverSpecs"),
        ("MinigbmGralloc", "QtiGrallocImpl"),
        ("12FakePlatform", "12PerfPlatform"),
        ("unlockHostImpl", "unlockVramImpl"),
        ("rcComposeAsync", "gslComposeAsyn"),
        ("transferToHost", "transferToVram"),
        ("init_emul_gles", "init_adren_gl2"),
        ("GLProcessPipe", "AdrenoGslChan"),
        ("getHostHandle", "getGslBufDesc"),
        ("isHostVisible", "isVramVisible"),
        ("10hostMalloc", "10vramMalloc"),
        ("lockHostImpl", "lockVramImpl"),
        ("4base5guest", "4base5adren"),
        ("virtio_gpu", "adreno_gsl"),
        ("glesv2_enc", "adrenogl2x"),
        ("8guestPtr", "8vramAddr"),
        ("rcDestroy", "gsDestroy"),
        ("rcEncoder", "gsEncoder"),
        ("VirtioGpu", "AdrenoGsl"),
        ("gfxstream", "adrenogsl"),
        ("qemu_pipe", "kgsl_chan"),
        ("rcCompose", "gslCompos"),
        ("8hostFree", "8vramFree"),
        ("8hostAddr", "8vramBase"),
        ("_fromhost", "_fromvram"),
        ("rcCreate", "gsCreate"),
        ("rcChoose", "gsChoose"),
        ("rcClient", "gsClient"),
        ("rcUpdate", "gsUpdate"),
        ("QemuPipe", "KgslChan"),
        ("Goldfish", "AdrenoHw"),
        ("goldfish", "adrenohw"),
        ("hostFree", "vramFree"),
        ("rcClose", "gsClose"),
        ("rcColor", "gsColor"),
        ("rcFlush", "gsFlush"),
        ("rcQuery", "gsQuery"),
        ("rcQueue", "gsQueue"),
        ("rcUnmap", "gsUnmap"),
        ("VirtGpu", "KgslGpu"),
        ("virtgpu", "kgslgpu"),
        ("_tohost", "_tovram"),
        ("rcBind", "gsBind"),
        ("rcMake", "gsMake"),
        ("rcOpen", "gsOpen"),
        ("rcPost", "gsPost"),
        ("rcRead", "gsRead"),
        ("rcSync", "gsSync"),
        ("rcWait", "gsWait"),
        ("rcGet", "gsGet"),
        ("rcSet", "gsSet"),
        ("rcSub", "gsSub"),
        ("rcMap", "gsMap"),
        ("rcHas", "gsHas"),
        ("rcFB", "gsFB"),
        ("rcIs", "gsIs"),
        ("AEMU", "QCOM")
    ]

    /// Equal-length ARM Mali symbol token mapping derived automatically from `defaultSymbolTokens`
    /// so Mali/Tensor/Exynos profiles contain zero Qualcomm Adreno/KGSL/QTI symbols.
    public static let maliSymbolTokens: [(String, String)] = defaultSymbolTokens.map { pair in
        let dst = pair.1
            .replacingOccurrences(of: "QtiGrallocImpl", with: "ArmGrallocImpl")
            .replacingOccurrences(of: "QtiKgsl", with: "ArmMali")
            .replacingOccurrences(of: "Adreno", with: "ArmGpu")
            .replacingOccurrences(of: "adreno", with: "armgpu")
            .replacingOccurrences(of: "Adren", with: "ArmGp")
            .replacingOccurrences(of: "adren", with: "armgp")
            .replacingOccurrences(of: "Kgsl", with: "Mali")
            .replacingOccurrences(of: "kgsl", with: "mali")
            .replacingOccurrences(of: "QCOM", with: "MALI")
        return (pair.0, dst)
    }

    public static func symbolTokens(isMali: Bool) -> [(String, String)] {
        isMali ? maliSymbolTokens : defaultSymbolTokens
    }

    public init() {}

    public func scrub(
        in data: inout Data,
        tokens: [(String, String)] = ELF64DynamicSymbolScrubber.defaultSymbolTokens
    ) -> ScrubResult {
        guard isValidELF64LE(data) else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }
        let byteTokens: [([UInt8], [UInt8])] = tokens.compactMap { pair in
            let fromBytes = Array(pair.0.utf8)
            let toBytes = Array(pair.1.utf8)
            guard !fromBytes.isEmpty, fromBytes.count == toBytes.count, fromBytes != toBytes else {
                return nil
            }
            return (fromBytes, toBytes)
        }
        guard !byteTokens.isEmpty else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }

        let sections = parseSectionHeaders(in: data)
        guard let dynsymSec = sections.first(where: { $0.type == Self.shtDynsym }),
              dynsymSec.entSize == 24,
              dynsymSec.size >= 24,
              dynsymSec.offset + dynsymSec.size <= data.count,
              dynsymSec.link >= 0,
              dynsymSec.link < sections.count else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }

        let dynstrSec = sections[dynsymSec.link]
        guard dynstrSec.size > 0, dynstrSec.offset + dynstrSec.size <= data.count else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }

        let nsyms = dynsymSec.size / 24
        guard nsyms > 1 else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }

        let dynamicSec = sections.first(where: { $0.type == Self.shtDynamic })
        let protectedStrOffsets = collectProtectedDynamicStringOffsets(
            in: data,
            dynamicSection: dynamicSec,
            dynstrSize: dynstrSec.size
        )

        var working = data
        let dynstrStart = dynstrSec.offset
        let dynstrEnd = dynstrSec.offset + dynstrSec.size
        var dynstrBytes = Array(working[dynstrStart..<dynstrEnd])

        let gnuHashSec = sections.first(where: { $0.type == Self.shtGnuHash })
        var symoffset = nsyms
        if let gh = gnuHashSec, gh.size >= 16, gh.offset + gh.size <= working.count {
            symoffset = Int(readUInt32LE(working, at: gh.offset + 4))
        }

        var renamedTotal = 0
        var renamedHashed = false
        var visitedOffsets: Set<Int> = []

        for symIndex in 1..<nsyms {
            let symOff = dynsymSec.offset + symIndex * 24
            let stName = Int(readUInt32LE(working, at: symOff))
            guard stName > 0, stName < dynstrBytes.count else { continue }
            if protectedStrOffsets.contains(stName) { continue }

            var endIdx = stName
            while endIdx < dynstrBytes.count && dynstrBytes[endIdx] != 0 {
                endIdx += 1
            }
            guard endIdx > stName else { continue }

            if visitedOffsets.contains(stName) {
                continue
            }
            visitedOffsets.insert(stName)

            let originalSlice = Array(dynstrBytes[stName..<endIdx])
            let replacedSlice = replaceTokensEqualLength(originalSlice, tokens: byteTokens)
            if replacedSlice != originalSlice {
                for i in 0..<replacedSlice.count {
                    dynstrBytes[stName + i] = replacedSlice[i]
                }
                renamedTotal += 1
                if symIndex >= symoffset {
                    renamedHashed = true
                }
            }
        }

        guard renamedTotal > 0 else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }

        // Write updated .dynstr bytes into working buffer
        working.replaceSubrange(dynstrStart..<dynstrEnd, with: dynstrBytes)

        // Check whether any hashed symbol changed even via suffix-sharing in .dynstr
        if !renamedHashed, let gh = gnuHashSec, gh.size >= 16, gh.offset + gh.size <= working.count {
            let origDynstr = Array(data[dynstrStart..<dynstrEnd])
            if symoffset < nsyms {
                for symIndex in symoffset..<nsyms {
                    let symOff = dynsymSec.offset + symIndex * 24
                    let stName = Int(readUInt32LE(working, at: symOff))
                    guard stName > 0, stName < dynstrBytes.count else { continue }
                    let origName = readCStringBytes(origDynstr, at: stName)
                    let newName = readCStringBytes(dynstrBytes, at: stName)
                    if origName != newName {
                        renamedHashed = true
                        break
                    }
                }
            }
        }

        // Fast path: only imported SHN_UNDEF symbols (< symoffset) changed; .gnu.hash untouched!
        if !renamedHashed {
            data = working
            return ScrubResult(renamedSymbols: renamedTotal, rebuiltHashTables: false, modified: true)
        }

        guard let gh = gnuHashSec, gh.size >= 16, gh.offset + gh.size <= working.count else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }

        let nbuckets = Int(readUInt32LE(working, at: gh.offset + 0))
        let ghSymOffset = Int(readUInt32LE(working, at: gh.offset + 4))
        let bloomSize = Int(readUInt32LE(working, at: gh.offset + 8))
        let bloomShift = UInt32(readUInt32LE(working, at: gh.offset + 12))

        let hashedCount = nsyms - ghSymOffset
        guard nbuckets > 0,
              ghSymOffset >= 1,
              ghSymOffset < nsyms,
              bloomSize > 0,
              (bloomSize & (bloomSize - 1)) == 0,
              hashedCount > 0 else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }

        let bloomOffset = gh.offset + 16
        let bucketsOffset = bloomOffset + bloomSize * 8
        let chainsOffset = bucketsOffset + nbuckets * 4
        let requiredHashEnd = chainsOffset + hashedCount * 4
        guard requiredHashEnd <= gh.offset + gh.size else {
            return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
        }

        // 1. Compute new GNU hashes & stably sort [ghSymOffset..<nsyms] by (bucket, oldIndex)
        struct HashedSymbolEntry {
            let bucket: Int
            let oldIndex: Int
            let hash: UInt32
            let rawSymBytes: [UInt8]
            let verSymValue: UInt16
        }

        let versymSec = sections.first(where: { $0.type == Self.shtGnuVersym && $0.link == dynsymSec.index })
        let hasValidVersym: Bool
        if let vs = versymSec, vs.entSize == 2, vs.size >= nsyms * 2, vs.offset + vs.size <= working.count {
            hasValidVersym = true
        } else {
            hasValidVersym = false
        }

        var hashedEntries: [HashedSymbolEntry] = []
        hashedEntries.reserveCapacity(hashedCount)
        for oldIdx in ghSymOffset..<nsyms {
            let symOff = dynsymSec.offset + oldIdx * 24
            let rawSym = Array(working[symOff..<(symOff + 24)])
            let stName = Int(readUInt32LE(working, at: symOff))
            let nameBytes = readCStringBytes(dynstrBytes, at: stName)
            let h = Self.gnuHash(nameBytes)
            let bucket = Int(h % UInt32(nbuckets))
            let verVal: UInt16
            if hasValidVersym, let vs = versymSec {
                verVal = readUInt16LE(working, at: vs.offset + oldIdx * 2)
            } else {
                verVal = 0
            }
            hashedEntries.append(
                HashedSymbolEntry(
                    bucket: bucket,
                    oldIndex: oldIdx,
                    hash: h,
                    rawSymBytes: rawSym,
                    verSymValue: verVal
                )
            )
        }

        hashedEntries.sort { lhs, rhs in
            if lhs.bucket != rhs.bucket {
                return lhs.bucket < rhs.bucket
            }
            return lhs.oldIndex < rhs.oldIndex
        }

        var oldToNew: [Int] = Array(0..<nsyms)
        for i in 0..<hashedCount {
            let newIdx = ghSymOffset + i
            let entry = hashedEntries[i]
            oldToNew[entry.oldIndex] = newIdx

            let dstSymOff = dynsymSec.offset + newIdx * 24
            working.replaceSubrange(dstSymOff..<(dstSymOff + 24), with: entry.rawSymBytes)

            if hasValidVersym, let vs = versymSec {
                writeUInt16LE(entry.verSymValue, into: &working, at: vs.offset + newIdx * 2)
            }
        }

        // 2. Remap all SHT_RELA & SHT_ANDROID_RELA sections referencing .dynsym
        for sec in sections where sec.link == dynsymSec.index {
            guard sec.size > 0, sec.offset + sec.size <= working.count else { continue }
            if sec.type == Self.shtRela {
                guard sec.entSize == 24 else {
                    return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
                }
                let relCount = sec.size / 24
                for i in 0..<relCount {
                    let relOff = sec.offset + i * 24
                    let rInfo = readUInt64LE(working, at: relOff + 8)
                    let oldSym = Int(rInfo >> 32)
                    if oldSym >= ghSymOffset && oldSym < nsyms {
                        let newSym = oldToNew[oldSym]
                        let updatedInfo = (UInt64(newSym) << 32) | (rInfo & 0xFFFF_FFFF)
                        writeUInt64LE(updatedInfo, into: &working, at: relOff + 8)
                    }
                }
            } else if sec.type == Self.shtAndroidRela {
                let rawPacked = Array(working[sec.offset..<(sec.offset + sec.size)])
                guard let decoded = decodeAPS2(rawPacked) else {
                    return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
                }
                var remapped: [PackedRelocation] = []
                remapped.reserveCapacity(decoded.count)
                for r in decoded {
                    let uInfo = UInt64(bitPattern: r.info)
                    let oldSym = Int(uInfo >> 32)
                    let newInfo: Int64
                    if oldSym >= ghSymOffset && oldSym < nsyms {
                        let newSym = oldToNew[oldSym]
                        newInfo = Int64(bitPattern: (UInt64(newSym) << 32) | (uInfo & 0xFFFF_FFFF))
                    } else {
                        newInfo = r.info
                    }
                    remapped.append(PackedRelocation(offset: r.offset, info: newInfo, addend: r.addend))
                }
                let encoded = encodeAPS2(remapped)
                guard encoded.count <= sec.size else {
                    return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
                }
                guard let verified = decodeAPS2(encoded), verified == remapped else {
                    return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
                }
                working.replaceSubrange(sec.offset..<(sec.offset + encoded.count), with: encoded)
                if encoded.count < sec.size {
                    let zeroPad = Array(repeating: UInt8(0), count: sec.size - encoded.count)
                    working.replaceSubrange((sec.offset + encoded.count)..<(sec.offset + sec.size), with: zeroPad)
                }
                // Update sh_size in section header & DT_ANDROID_RELASZ in .dynamic
                writeUInt64LE(UInt64(encoded.count), into: &working, at: sec.headerOffset + 32)
                if let dynSec = dynamicSec {
                    updateDynamicTag(
                        in: &working,
                        dynamicSection: dynSec,
                        tag: Self.dtAndroidRelasz,
                        newValue: UInt64(encoded.count)
                    )
                }
            }
        }

        // 3. Rebuild 64-bit Bloom filter, buckets, and chains in .gnu.hash
        var bloom = Array(repeating: UInt64(0), count: bloomSize)
        var buckets = Array(repeating: UInt32(0), count: nbuckets)
        var chains = Array(repeating: UInt32(0), count: hashedCount)

        for i in 0..<hashedCount {
            let entry = hashedEntries[i]
            let h = entry.hash
            let wordIdx = Int((h >> 6) & UInt32(bloomSize - 1))
            let bit1 = UInt64(1) << UInt64(h & 63)
            let bit2 = UInt64(1) << UInt64((h >> bloomShift) & 63)
            bloom[wordIdx] |= (bit1 | bit2)

            let b = entry.bucket
            if buckets[b] == 0 {
                buckets[b] = UInt32(ghSymOffset + i)
            }
            let isLast = (i + 1 == hashedCount) || (hashedEntries[i + 1].bucket != b)
            chains[i] = (h & ~UInt32(1)) | (isLast ? UInt32(1) : UInt32(0))
        }

        for i in 0..<bloomSize {
            writeUInt64LE(bloom[i], into: &working, at: bloomOffset + i * 8)
        }
        for i in 0..<nbuckets {
            writeUInt32LE(buckets[i], into: &working, at: bucketsOffset + i * 4)
        }
        for i in 0..<hashedCount {
            writeUInt32LE(chains[i], into: &working, at: chainsOffset + i * 4)
        }

        // 4. Optional SysV .hash rebuild if present
        if let sysvHash = sections.first(where: { $0.type == Self.shtHash && $0.link == dynsymSec.index }),
           sysvHash.size >= 8,
           sysvHash.offset + sysvHash.size <= working.count {
            let sysvBucketsCount = Int(readUInt32LE(working, at: sysvHash.offset))
            let sysvChainCount = Int(readUInt32LE(working, at: sysvHash.offset + 4))
            if sysvBucketsCount > 0 && sysvChainCount == nsyms &&
                8 + (sysvBucketsCount + sysvChainCount) * 4 <= sysvHash.size {
                var sBuckets = Array(repeating: UInt32(0), count: sysvBucketsCount)
                var sChains = Array(repeating: UInt32(0), count: sysvChainCount)
                for symIdx in 1..<nsyms {
                    let symOff = dynsymSec.offset + symIdx * 24
                    let stName = Int(readUInt32LE(working, at: symOff))
                    let nameBytes = readCStringBytes(dynstrBytes, at: stName)
                    let b = Int(Self.elfSysVHash(nameBytes) % UInt32(sysvBucketsCount))
                    sChains[symIdx] = sBuckets[b]
                    sBuckets[b] = UInt32(symIdx)
                }
                for i in 0..<sysvBucketsCount {
                    writeUInt32LE(sBuckets[i], into: &working, at: sysvHash.offset + 8 + i * 4)
                }
                for i in 0..<sysvChainCount {
                    writeUInt32LE(sChains[i], into: &working, at: sysvHash.offset + 8 + (sysvBucketsCount + i) * 4)
                }
            }
        }

        // 5. Self-validate Bionic-compatible GNU hash lookup on all exported symbols
        for i in 0..<hashedCount {
            let symIdx = ghSymOffset + i
            let symOff = dynsymSec.offset + symIdx * 24
            let stName = Int(readUInt32LE(working, at: symOff))
            let nameBytes = readCStringBytes(dynstrBytes, at: stName)
            guard !nameBytes.isEmpty else { continue }
            guard Self.gnuHashLookup(
                name: nameBytes,
                in: working,
                dynsymOffset: dynsymSec.offset,
                dynstrBytes: dynstrBytes,
                gnuHashOffset: gh.offset,
                nsyms: nsyms
            ) != nil else {
                return ScrubResult(renamedSymbols: 0, rebuiltHashTables: false, modified: false)
            }
        }

        data = working
        return ScrubResult(renamedSymbols: renamedTotal, rebuiltHashTables: true, modified: true)
    }

    /// Replaces NUL-terminated strings strictly inside `.rodata` (`SHT_PROGBITS` non-exec alloc sections
    /// named `.rodata`) so log tags and source paths are scrubbed without ever touching `.dynstr` or code.
    public func scrubRodataStrings(
        in data: inout Data,
        replacements: [(String, String)]
    ) -> Bool {
        guard isValidELF64LE(data), !replacements.isEmpty else { return false }
        let shOff = Int(readUInt64LE(data, at: 40))
        let shEntSize = Int(readUInt16LE(data, at: 58))
        let shNum = Int(readUInt16LE(data, at: 60))
        let shStrNdx = Int(readUInt16LE(data, at: 62))
        guard shEntSize >= 64, shNum > 0, shStrNdx < shNum, shOff + shEntSize * shNum <= data.count else {
            return false
        }
        let shstrSecOff = Int(readUInt64LE(data, at: shOff + shStrNdx * shEntSize + 24))
        let shstrSecSize = Int(readUInt64LE(data, at: shOff + shStrNdx * shEntSize + 32))
        guard shstrSecOff + shstrSecSize <= data.count else { return false }
        let shstrBytes = Array(data[shstrSecOff..<(shstrSecOff + shstrSecSize)])

        var rodataRange: Range<Int>?
        for i in 0..<shNum {
            let off = shOff + i * shEntSize
            let nameOff = Int(readUInt32LE(data, at: off))
            let secName = String(decoding: readCStringBytes(shstrBytes, at: nameOff), as: UTF8.self)
            if secName == ".rodata" {
                let secOff = Int(readUInt64LE(data, at: off + 24))
                let secSize = Int(readUInt64LE(data, at: off + 32))
                if secOff >= 0 && secSize > 0 && secOff + secSize <= data.count {
                    rodataRange = secOff..<(secOff + secSize)
                }
                break
            }
        }
        guard let range = rodataRange else { return false }

        var anyChanged = false
        for (oldStr, newStr) in replacements {
            let oldBytes = Data(oldStr.utf8) + Data([0])
            let newRaw = Data(newStr.utf8)
            guard !oldStr.isEmpty, newRaw.count <= oldStr.utf8.count else { continue }
            var padded = newRaw
            padded.append(Data(repeating: 0, count: oldBytes.count - newRaw.count))

            var cursor = range.lowerBound
            while cursor < range.upperBound,
                  let found = data.range(of: oldBytes, in: cursor..<range.upperBound) {
                // Only match complete NUL-bounded strings so wire-protocol strings like "pipe:GLProcessPipe"
                // are never corrupted by suffix matches.
                if found.lowerBound == range.lowerBound || data[found.lowerBound - 1] == 0 {
                    data.replaceSubrange(found, with: padded)
                    anyChanged = true
                }
                cursor = found.upperBound
            }
        }
        return anyChanged
    }

    /// Performs strictly equal-length substring substitutions inside NUL-terminated C strings
    /// located exclusively within the `.rodata` section, skipping wire-protocol strings
    /// (`pipe:`, `VK_GOOGLE`, `/dev/`) so runtime IPC and Vulkan protocol stay 100% intact.
    public func scrubRodataSubstrings(
        in data: inout Data,
        equalLengthReplacements: [(String, String)]
    ) -> Bool {
        guard isValidELF64LE(data), !equalLengthReplacements.isEmpty else { return false }
        let bytePairs: [([UInt8], [UInt8])] = equalLengthReplacements.compactMap { pair in
            let fromBytes = Array(pair.0.utf8)
            let toBytes = Array(pair.1.utf8)
            guard !fromBytes.isEmpty, fromBytes.count == toBytes.count, fromBytes != toBytes else {
                return nil
            }
            return (fromBytes, toBytes)
        }
        guard !bytePairs.isEmpty else { return false }

        let shOff = Int(readUInt64LE(data, at: 40))
        let shEntSize = Int(readUInt16LE(data, at: 58))
        let shNum = Int(readUInt16LE(data, at: 60))
        let shStrIdx = Int(readUInt16LE(data, at: 62))
        guard shEntSize >= 64, shNum > 0, shStrIdx < shNum, shOff + shEntSize * shNum <= data.count else {
            return false
        }
        let shstrHdrOff = shOff + shStrIdx * shEntSize
        let shstrSecOff = Int(readUInt64LE(data, at: shstrHdrOff + 24))
        let shstrSecSize = Int(readUInt64LE(data, at: shstrHdrOff + 32))
        guard shstrSecOff + shstrSecSize <= data.count else { return false }
        let shstrBytes = Array(data[shstrSecOff..<(shstrSecOff + shstrSecSize)])

        var rodataRange: Range<Int>?
        for i in 0..<shNum {
            let off = shOff + i * shEntSize
            let nameOff = Int(readUInt32LE(data, at: off))
            let secName = String(decoding: readCStringBytes(shstrBytes, at: nameOff), as: UTF8.self)
            if secName == ".rodata" {
                let secOff = Int(readUInt64LE(data, at: off + 24))
                let secSize = Int(readUInt64LE(data, at: off + 32))
                if secOff >= 0 && secSize > 0 && secOff + secSize <= data.count {
                    rodataRange = secOff..<(secOff + secSize)
                }
                break
            }
        }
        guard let range = rodataRange else { return false }

        let protectedTokens: [[UInt8]] = [
            Array("pipe:".utf8),
            Array("VK_GOOGLE".utf8),
            Array("/dev/".utf8)
        ]

        var roBytes = Array(data[range])
        var anyChanged = false
        var pos = 0
        let total = roBytes.count
        while pos < total {
            if roBytes[pos] == 0 {
                pos += 1
                continue
            }
            var end = pos
            while end < total && roBytes[end] != 0 {
                end += 1
            }
            let strLen = end - pos
            if strLen >= 4 {
                let slice = Array(roBytes[pos..<end])
                var isProtected = false
                for guardTok in protectedTokens {
                    if containsSubsequence(slice, needle: guardTok) {
                        isProtected = true
                        break
                    }
                }
                if !isProtected {
                    let replaced = replaceTokensEqualLength(slice, tokens: bytePairs)
                    if replaced != slice {
                        for k in 0..<strLen {
                            roBytes[pos + k] = replaced[k]
                        }
                        anyChanged = true
                    }
                }
            }
            pos = end + 1
        }
        if anyChanged {
            data.replaceSubrange(range, with: roBytes)
        }
        return anyChanged
    }

    /// Zeroes out NUL-terminated C-strings inside the `.rodata` section that contain any of
    /// the given unused UI or translator tokens, leaving all other ELF sections untouched.
    public func zeroRodataMatchingCStrings(
        in data: inout Data,
        containing substrings: [String]
    ) -> Bool {
        guard isValidELF64LE(data), !substrings.isEmpty else { return false }
        let needles: [[UInt8]] = substrings.compactMap { s in
            let b = Array(s.utf8)
            return b.isEmpty ? nil : b
        }
        guard !needles.isEmpty else { return false }

        let shOff = Int(readUInt64LE(data, at: 40))
        let shEntSize = Int(readUInt16LE(data, at: 58))
        let shNum = Int(readUInt16LE(data, at: 60))
        let shStrIdx = Int(readUInt16LE(data, at: 62))
        guard shEntSize >= 64, shNum > 0, shStrIdx < shNum, shOff + shEntSize * shNum <= data.count else {
            return false
        }
        let shstrHdrOff = shOff + shStrIdx * shEntSize
        let shstrSecOff = Int(readUInt64LE(data, at: shstrHdrOff + 24))
        let shstrSecSize = Int(readUInt64LE(data, at: shstrHdrOff + 32))
        guard shstrSecOff + shstrSecSize <= data.count else { return false }
        let shstrBytes = Array(data[shstrSecOff..<(shstrSecOff + shstrSecSize)])

        var rodataRange: Range<Int>?
        for i in 0..<shNum {
            let off = shOff + i * shEntSize
            let nameOff = Int(readUInt32LE(data, at: off))
            let secName = String(decoding: readCStringBytes(shstrBytes, at: nameOff), as: UTF8.self)
            if secName == ".rodata" {
                let secOff = Int(readUInt64LE(data, at: off + 24))
                let secSize = Int(readUInt64LE(data, at: off + 32))
                if secOff >= 0 && secSize > 0 && secOff + secSize <= data.count {
                    rodataRange = secOff..<(secOff + secSize)
                }
                break
            }
        }
        guard let range = rodataRange else { return false }

        let protectedTokens: [[UInt8]] = [
            Array("pipe:".utf8),
            Array("VK_GOOGLE".utf8),
            Array("/dev/".utf8)
        ]

        var roBytes = Array(data[range])
        var anyChanged = false
        var pos = 0
        let total = roBytes.count
        while pos < total {
            if roBytes[pos] == 0 {
                pos += 1
                continue
            }
            var end = pos
            while end < total && roBytes[end] != 0 {
                end += 1
            }
            let strLen = end - pos
            if strLen >= 4 {
                let slice = Array(roBytes[pos..<end])
                var isProtected = false
                for guardTok in protectedTokens {
                    if containsSubsequence(slice, needle: guardTok) {
                        isProtected = true
                        break
                    }
                }
                if !isProtected {
                    var matched = false
                    for needle in needles {
                        if containsSubsequence(slice, needle: needle) {
                            matched = true
                            break
                        }
                    }
                    if matched {
                        for k in pos..<end {
                            roBytes[k] = 0
                        }
                        anyChanged = true
                    }
                }
            }
            pos = end + 1
        }
        if anyChanged {
            data.replaceSubrange(range, with: roBytes)
        }
        return anyChanged
    }

    private func containsSubsequence(_ haystack: [UInt8], needle: [UInt8]) -> Bool {
        let nLen = needle.count
        guard nLen > 0, haystack.count >= nLen else { return false }
        for i in 0...(haystack.count - nLen) {
            var ok = true
            for j in 0..<nLen {
                if haystack[i + j] != needle[j] {
                    ok = false
                    break
                }
            }
            if ok { return true }
        }
        return false
    }

    // MARK: - Hash & Lookup Helpers (Public for unit testing)

    public static func gnuHash(_ bytes: [UInt8]) -> UInt32 {
        var h: UInt32 = 5381
        for b in bytes {
            h = h &* 33 &+ UInt32(b)
        }
        return h
    }

    public static func elfSysVHash(_ bytes: [UInt8]) -> UInt32 {
        var h: UInt32 = 0
        for b in bytes {
            h = (h << 4) &+ UInt32(b)
            let g = h & 0xF000_0000
            if g != 0 {
                h ^= g >> 24
            }
            h &= ~g
        }
        return h
    }

    /// Executes the exact Android Bionic linker `.gnu.hash` symbol lookup algorithm.
    public static func gnuHashLookup(
        name: [UInt8],
        in elf: Data,
        dynsymOffset: Int,
        dynstrBytes: [UInt8],
        gnuHashOffset: Int,
        nsyms: Int
    ) -> Int? {
        let nbuckets = Int(readUInt32LEStatic(elf, at: gnuHashOffset + 0))
        let symoffset = Int(readUInt32LEStatic(elf, at: gnuHashOffset + 4))
        let bloomSize = Int(readUInt32LEStatic(elf, at: gnuHashOffset + 8))
        let bloomShift = readUInt32LEStatic(elf, at: gnuHashOffset + 12)
        guard nbuckets > 0, bloomSize > 0, symoffset < nsyms else { return nil }

        let h = gnuHash(name)
        let bloomOff = gnuHashOffset + 16
        let wordIdx = Int((h >> 6) & UInt32(bloomSize - 1))
        let word = readUInt64LEStatic(elf, at: bloomOff + wordIdx * 8)
        let mask = (UInt64(1) << UInt64(h & 63)) | (UInt64(1) << UInt64((h >> bloomShift) & 63))
        if (word & mask) != mask {
            return nil
        }

        let bucketsOff = bloomOff + bloomSize * 8
        let chainsOff = bucketsOff + nbuckets * 4
        var symIdx = Int(readUInt32LEStatic(elf, at: bucketsOff + Int(h % UInt32(nbuckets)) * 4))
        if symIdx == 0 {
            return nil
        }
        while symIdx < nsyms {
            let chainVal = readUInt32LEStatic(elf, at: chainsOff + (symIdx - symoffset) * 4)
            if ((chainVal ^ h) & ~UInt32(1)) == 0 {
                let stName = Int(readUInt32LEStatic(elf, at: dynsymOffset + symIdx * 24))
                let cand = readCStringBytesStatic(dynstrBytes, at: stName)
                if cand == name {
                    return symIdx
                }
            }
            if (chainVal & 1) != 0 {
                break
            }
            symIdx += 1
        }
        return nil
    }

    // MARK: - APS2 (SHT_ANDROID_RELA) Packed Relocation Codec

    private func decodeAPS2(_ buf: [UInt8]) -> [PackedRelocation]? {
        guard buf.count >= 4,
              buf[0] == 0x41, buf[1] == 0x50, buf[2] == 0x53, buf[3] == 0x32 else {
            return nil
        }
        var pos = 4
        guard let numRelocs = readSLEB128(buf, pos: &pos),
              numRelocs >= 0,
              var offset = readSLEB128(buf, pos: &pos) else {
            return nil
        }
        var relocs: [PackedRelocation] = []
        relocs.reserveCapacity(Int(numRelocs))
        var addend: Int64 = 0

        while Int64(relocs.count) < numRelocs {
            guard let gSize = readSLEB128(buf, pos: &pos),
                  gSize > 0,
                  let gFlags = readSLEB128(buf, pos: &pos) else {
                return nil
            }
            var gOffDelta: Int64 = 0
            if (gFlags & Self.aps2GroupedByOffsetDelta) != 0 {
                guard let v = readSLEB128(buf, pos: &pos) else { return nil }
                gOffDelta = v
            }
            var gRInfo: Int64 = 0
            if (gFlags & Self.aps2GroupedByInfo) != 0 {
                guard let v = readSLEB128(buf, pos: &pos) else { return nil }
                gRInfo = v
            }
            if (gFlags & Self.aps2GroupedByAddend) != 0 && (gFlags & Self.aps2GroupHasAddend) != 0 {
                guard let d = readSLEB128(buf, pos: &pos) else { return nil }
                addend &+= d
            } else if (gFlags & Self.aps2GroupHasAddend) == 0 {
                addend = 0
            }

            for _ in 0..<gSize {
                if (gFlags & Self.aps2GroupedByOffsetDelta) != 0 {
                    offset &+= gOffDelta
                } else {
                    guard let d = readSLEB128(buf, pos: &pos) else { return nil }
                    offset &+= d
                }
                let rInfo: Int64
                if (gFlags & Self.aps2GroupedByInfo) != 0 {
                    rInfo = gRInfo
                } else {
                    guard let v = readSLEB128(buf, pos: &pos) else { return nil }
                    rInfo = v
                }
                if (gFlags & Self.aps2GroupHasAddend) != 0 && (gFlags & Self.aps2GroupedByAddend) == 0 {
                    guard let d = readSLEB128(buf, pos: &pos) else { return nil }
                    addend &+= d
                }
                relocs.append(PackedRelocation(offset: offset, info: rInfo, addend: addend))
            }
        }
        guard pos == buf.count else {
            return nil
        }
        return relocs
    }

    private func encodeAPS2(_ relocs: [PackedRelocation]) -> [UInt8] {
        var out: [UInt8] = [0x41, 0x50, 0x53, 0x32] // "APS2"
        appendSLEB128(Int64(relocs.count), to: &out)
        if relocs.isEmpty {
            appendSLEB128(0, to: &out)
            return out
        }

        let baseOff = relocs[0].offset
        appendSLEB128(baseOff, to: &out)
        var prevOff = baseOff
        var prevAdd: Int64 = 0
        var i = 0
        let n = relocs.count

        while i < n {
            let ri0 = relocs[i].info
            let hasAdd0 = relocs[i].addend != 0
            var j = i + 1
            while j < n && relocs[j].info == ri0 && ((relocs[j].addend != 0) == hasAdd0) {
                j += 1
            }

            if j - i >= 2 {
                let firstDelta = relocs[i].offset &- prevOff
                var constOff = true
                for k in (i + 1)..<j {
                    if (relocs[k].offset &- relocs[k - 1].offset) != firstDelta {
                        constOff = false
                        break
                    }
                }
                var constAdd = hasAdd0
                if constAdd {
                    for k in (i + 1)..<j {
                        if relocs[k].addend != relocs[i].addend {
                            constAdd = false
                            break
                        }
                    }
                }
                var flags = Self.aps2GroupedByInfo
                if constOff { flags |= Self.aps2GroupedByOffsetDelta }
                if hasAdd0 { flags |= Self.aps2GroupHasAddend }
                if constAdd { flags |= Self.aps2GroupedByAddend }

                appendSLEB128(Int64(j - i), to: &out)
                appendSLEB128(flags, to: &out)
                if constOff {
                    appendSLEB128(firstDelta, to: &out)
                }
                appendSLEB128(ri0, to: &out)
                if constAdd {
                    appendSLEB128(relocs[i].addend &- prevAdd, to: &out)
                    prevAdd = relocs[i].addend
                } else if !hasAdd0 {
                    prevAdd = 0
                }
                for k in i..<j {
                    if !constOff {
                        appendSLEB128(relocs[k].offset &- prevOff, to: &out)
                    }
                    prevOff = relocs[k].offset
                    if hasAdd0 && !constAdd {
                        appendSLEB128(relocs[k].addend &- prevAdd, to: &out)
                        prevAdd = relocs[k].addend
                    }
                }
                i = j
            } else {
                var runEnd = i + 1
                while runEnd < n && ((relocs[runEnd].addend != 0) == hasAdd0) {
                    if runEnd + 1 < n &&
                        relocs[runEnd].info == relocs[runEnd + 1].info &&
                        ((relocs[runEnd + 1].addend != 0) == hasAdd0) {
                        break
                    }
                    runEnd += 1
                }
                var k = i
                while k < runEnd {
                    let d0 = relocs[k].offset &- prevOff
                    var m = k + 1
                    if k + 1 < runEnd && (relocs[k + 1].offset &- relocs[k].offset) == d0 {
                        while m < runEnd && (relocs[m].offset &- relocs[m - 1].offset) == d0 {
                            m += 1
                        }
                    }
                    if m - k >= 2 {
                        var constAdd = hasAdd0
                        if constAdd {
                            for t in (k + 1)..<m {
                                if relocs[t].addend != relocs[k].addend {
                                    constAdd = false
                                    break
                                }
                            }
                        }
                        var flags = Self.aps2GroupedByOffsetDelta
                        if hasAdd0 { flags |= Self.aps2GroupHasAddend }
                        if constAdd { flags |= Self.aps2GroupedByAddend }
                        appendSLEB128(Int64(m - k), to: &out)
                        appendSLEB128(flags, to: &out)
                        appendSLEB128(d0, to: &out)
                        if constAdd {
                            appendSLEB128(relocs[k].addend &- prevAdd, to: &out)
                            prevAdd = relocs[k].addend
                        } else if !hasAdd0 {
                            prevAdd = 0
                        }
                        for t in k..<m {
                            prevOff = relocs[t].offset
                            appendSLEB128(relocs[t].info, to: &out)
                            if hasAdd0 && !constAdd {
                                appendSLEB128(relocs[t].addend &- prevAdd, to: &out)
                                prevAdd = relocs[t].addend
                            }
                        }
                        k = m
                    } else {
                        var u = k + 1
                        while u < runEnd {
                            if u + 1 < runEnd &&
                                (relocs[u + 1].offset &- relocs[u].offset) == (relocs[u].offset &- relocs[u - 1].offset) {
                                break
                            }
                            u += 1
                        }
                        let flags: Int64 = hasAdd0 ? Self.aps2GroupHasAddend : 0
                        appendSLEB128(Int64(u - k), to: &out)
                        appendSLEB128(flags, to: &out)
                        if !hasAdd0 {
                            prevAdd = 0
                        }
                        for t in k..<u {
                            appendSLEB128(relocs[t].offset &- prevOff, to: &out)
                            prevOff = relocs[t].offset
                            appendSLEB128(relocs[t].info, to: &out)
                            if hasAdd0 {
                                appendSLEB128(relocs[t].addend &- prevAdd, to: &out)
                                prevAdd = relocs[t].addend
                            }
                        }
                        k = u
                    }
                }
                i = runEnd
            }
        }
        return out
    }

    private func readSLEB128(_ buf: [UInt8], pos: inout Int) -> Int64? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while pos < buf.count {
            let byte = buf[pos]
            pos += 1
            let chunk = UInt64(byte & 0x7F)
            if shift < 64 {
                result |= chunk << shift
            }
            shift += 7
            if (byte & 0x80) == 0 {
                if shift < 64 && (byte & 0x40) != 0 {
                    result |= (~UInt64(0)) << shift
                }
                return Int64(bitPattern: result)
            }
            if shift > 70 {
                return nil
            }
        }
        return nil
    }

    private func appendSLEB128(_ value: Int64, to out: inout [UInt8]) {
        var v = value
        while true {
            let byte = UInt8(truncatingIfNeeded: v & 0x7F)
            v >>= 7
            let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0)
            if done {
                out.append(byte)
                return
            }
            out.append(byte | 0x80)
        }
    }

    // MARK: - ELF64 Binary Helpers

    private func isValidELF64LE(_ data: Data) -> Bool {
        data.count >= 64
            && data[0] == 0x7F
            && data[1] == 0x45
            && data[2] == 0x4C
            && data[3] == 0x46
            && data[4] == 2
            && data[5] == 1
    }

    private func parseSectionHeaders(in data: Data) -> [SectionHeader] {
        let shOff = Int(readUInt64LE(data, at: 40))
        let shEntSize = Int(readUInt16LE(data, at: 58))
        let shNum = Int(readUInt16LE(data, at: 60))
        guard shEntSize >= 64, shNum > 0, shOff >= 0, shOff + shEntSize * shNum <= data.count else {
            return []
        }
        var headers: [SectionHeader] = []
        headers.reserveCapacity(shNum)
        for i in 0..<shNum {
            let off = shOff + i * shEntSize
            let shType = readUInt32LE(data, at: off + 4)
            let secOff = Int(readUInt64LE(data, at: off + 24))
            let secSize = Int(readUInt64LE(data, at: off + 32))
            let secLink = Int(readUInt32LE(data, at: off + 40))
            let secEntSize = Int(readUInt64LE(data, at: off + 56))
            headers.append(
                SectionHeader(
                    index: i,
                    headerOffset: off,
                    type: shType,
                    offset: secOff,
                    size: secSize,
                    link: secLink,
                    entSize: secEntSize
                )
            )
        }
        return headers
    }

    private func collectProtectedDynamicStringOffsets(
        in data: Data,
        dynamicSection: SectionHeader?,
        dynstrSize: Int
    ) -> Set<Int> {
        guard let dyn = dynamicSection, dyn.offset + dyn.size <= data.count else {
            return []
        }
        var offsets: Set<Int> = []
        var cursor = dyn.offset
        let end = dyn.offset + dyn.size
        while cursor + 16 <= end {
            let tag = Int64(bitPattern: readUInt64LE(data, at: cursor))
            let val = Int(readUInt64LE(data, at: cursor + 8))
            if tag == 0 { break }
            if (tag == Self.dtNeeded || tag == Self.dtSoname || tag == Self.dtRpath || tag == Self.dtRunpath),
               val > 0 && val < dynstrSize {
                offsets.insert(val)
            }
            cursor += 16
        }
        return offsets
    }

    private func updateDynamicTag(
        in data: inout Data,
        dynamicSection: SectionHeader,
        tag targetTag: Int64,
        newValue: UInt64
    ) {
        guard dynamicSection.offset + dynamicSection.size <= data.count else { return }
        var cursor = dynamicSection.offset
        let end = dynamicSection.offset + dynamicSection.size
        while cursor + 16 <= end {
            let tag = Int64(bitPattern: readUInt64LE(data, at: cursor))
            if tag == 0 { break }
            if tag == targetTag {
                writeUInt64LE(newValue, into: &data, at: cursor + 8)
                return
            }
            cursor += 16
        }
    }

    private func replaceTokensEqualLength(_ input: [UInt8], tokens: [([UInt8], [UInt8])]) -> [UInt8] {
        var bytes = input
        for (needle, replacement) in tokens {
            let nLen = needle.count
            guard bytes.count >= nLen else { continue }
            var i = 0
            while i <= bytes.count - nLen {
                var matched = true
                for j in 0..<nLen {
                    if bytes[i + j] != needle[j] {
                        matched = false
                        break
                    }
                }
                if matched {
                    for j in 0..<nLen {
                        bytes[i + j] = replacement[j]
                    }
                    i += nLen
                } else {
                    i += 1
                }
            }
        }
        return bytes
    }

    private func readCStringBytes(_ table: [UInt8], at offset: Int) -> [UInt8] {
        Self.readCStringBytesStatic(table, at: offset)
    }

    private static func readCStringBytesStatic(_ table: [UInt8], at offset: Int) -> [UInt8] {
        guard offset >= 0, offset < table.count else { return [] }
        var end = offset
        while end < table.count && table[end] != 0 {
            end += 1
        }
        return Array(table[offset..<end])
    }

    private func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        Self.readUInt32LEStatic(data, at: offset)
    }

    private static func readUInt32LEStatic(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        Self.readUInt64LEStatic(data, at: offset)
    }

    private static func readUInt64LEStatic(_ data: Data, at offset: Int) -> UInt64 {
        let lo = UInt64(readUInt32LEStatic(data, at: offset))
        let hi = UInt64(readUInt32LEStatic(data, at: offset + 4))
        return lo | (hi << 32)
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
        writeUInt32LE(UInt32(value & 0xFFFF_FFFF), into: &data, at: offset)
        writeUInt32LE(UInt32((value >> 32) & 0xFFFF_FFFF), into: &data, at: offset + 4)
    }
}
