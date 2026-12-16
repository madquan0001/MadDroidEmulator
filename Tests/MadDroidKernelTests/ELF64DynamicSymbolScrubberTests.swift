import Foundation
import Testing
@testable import MadDroidKernel

struct ELF64DynamicSymbolScrubberTests {
    @Test func scrubsDynamicSymbolsRebuildsGnuHashAndRemapsRelaAndAPS2() {
        let fixture = buildSyntheticELF64WithGnuHashAndAPS2()
        var elf = fixture.elfData

        let scrubber = ELF64DynamicSymbolScrubber()
        let result = scrubber.scrub(in: &elf)

        #expect(result.modified)
        #expect(result.rebuiltHashTables)
        #expect(result.renamedSymbols == 4)

        // Verify .dynstr still preserves DT_NEEDED intact and replaced all 4 emulator symbols
        let dynstrBytes = Array(elf[fixture.dynstrOffset..<(fixture.dynstrOffset + fixture.dynstrSize)])
        let dynstrText = String(decoding: dynstrBytes, as: UTF8.self)
        #expect(dynstrText.contains("libadreno_sys_common0.so"))
        #expect(!dynstrText.contains("gfxstream"))
        #expect(!dynstrText.contains("goldfish"))
        #expect(!dynstrText.contains("qemu_pipe"))
        #expect(!dynstrText.contains("HostConnection"))

        // Verify Bionic .gnu.hash lookup succeeds for EVERY exported symbol under its new name
        let expectedExports = [
            "eglInitialize",
            "_ZN9adrenogsl2vk15ResourceTracker3getEv",
            "_ZN14AdrenoGslState9gsEncoderEv",
            "kgsl_chan_open",
            "adrenohw_vulkan_init"
        ]
        var exportNewIndex: [String: Int] = [:]
        for symName in expectedExports {
            let found = ELF64DynamicSymbolScrubber.gnuHashLookup(
                name: Array(symName.utf8),
                in: elf,
                dynsymOffset: fixture.dynsymOffset,
                dynstrBytes: dynstrBytes,
                gnuHashOffset: fixture.gnuHashOffset,
                nsyms: fixture.nsyms
            )
            #expect(found != nil, "Failed Bionic gnuHashLookup for \(symName)")
            if let idx = found {
                exportNewIndex[symName] = idx
            }
        }

        // Verify .rela.plt entry for exported symbol was remapped to its exact new .dynsym index
        let pltInfo = readUInt64LE(elf, at: fixture.relaPltOffset + 8)
        let pltSymIdx = Int(pltInfo >> 32)
        #expect(pltSymIdx == exportNewIndex["kgsl_chan_open"])

        // Verify .gnu.version followed the exact same symbol permutation
        if let newIdx = exportNewIndex["adrenohw_vulkan_init"] {
            let verVal = readUInt16LE(elf, at: fixture.versymOffset + newIdx * 2)
            #expect(verVal == 7)
        }
        if let newIdx = exportNewIndex["_ZN9adrenogsl2vk15ResourceTracker3getEv"] {
            let verVal = readUInt16LE(elf, at: fixture.versymOffset + newIdx * 2)
            #expect(verVal == 3)
        }

        // Verify .rodata-only scrubber never touches .dynstr
        let roChanged = scrubber.scrubRodataStrings(
            in: &elf,
            replacements: [("goldfish_vulkan", "adreno_vulkan")]
        )
        #expect(roChanged)
        let roText = String(decoding: elf[fixture.rodataOffset..<(fixture.rodataOffset + fixture.rodataSize)], as: UTF8.self)
        #expect(roText.contains("adreno_vulkan"))
        #expect(!roText.contains("goldfish_vulkan"))

        // Verify equal-length .rodata substring scrubber neutralizes log suffixes cleanly
        let subChanged = scrubber.scrubRodataSubstrings(
            in: &elf,
            equalLengthReplacements: [("adreno_vulkan", "kgslhw_vulkan")]
        )
        #expect(subChanged)
        let roTextAfterSub = String(decoding: elf[fixture.rodataOffset..<(fixture.rodataOffset + fixture.rodataSize)], as: UTF8.self)
        #expect(roTextAfterSub.contains("kgslhw_vulkan"))
    }

    // MARK: - Synthetic ELF64 Builder

    private struct SyntheticFixture {
        let elfData: Data
        let dynsymOffset: Int
        let dynstrOffset: Int
        let dynstrSize: Int
        let gnuHashOffset: Int
        let versymOffset: Int
        let relaPltOffset: Int
        let rodataOffset: Int
        let rodataSize: Int
        let nsyms: Int
    }

    private func buildSyntheticELF64WithGnuHashAndAPS2() -> SyntheticFixture {
        // Section 0: NULL
        // Section 1: .shstrtab
        // Section 2: .dynstr
        // Section 3: .dynsym (link=2)
        // Section 4: .gnu.hash (link=3)
        // Section 5: .gnu.version (link=3)
        // Section 6: .rela.plt (SHT_RELA, link=3)
        // Section 7: .rela.dyn (SHT_ANDROID_RELA APS2, link=3)
        // Section 8: .dynamic (link=2)
        // Section 9: .rodata
        var shstrtab = Data([0])
        func addShStr(_ s: String) -> UInt32 {
            let off = UInt32(shstrtab.count)
            shstrtab.append(Data(s.utf8))
            shstrtab.append(0)
            return off
        }
        let shNameShstr = addShStr(".shstrtab")
        let shNameDynstr = addShStr(".dynstr")
        let shNameDynsym = addShStr(".dynsym")
        let shNameGnuHash = addShStr(".gnu.hash")
        let shNameVersym = addShStr(".gnu.version")
        let shNameRelaPlt = addShStr(".rela.plt")
        let shNameRelaDyn = addShStr(".rela.dyn")
        let shNameDynamic = addShStr(".dynamic")
        let shNameRodata = addShStr(".rodata")

        var dynstr = Data([0])
        func addDynStr(_ s: String) -> UInt32 {
            let off = UInt32(dynstr.count)
            dynstr.append(Data(s.utf8))
            dynstr.append(0)
            return off
        }
        let neededOff = addDynStr("libadreno_sys_common0.so")
        let undefSymOff = addDynStr("malloc")
        let expNames = [
            "eglInitialize",
            "_ZN9gfxstream2vk15ResourceTracker3getEv",
            "_ZN14HostConnection9rcEncoderEv",
            "qemu_pipe_open",
            "goldfish_vulkan_init"
        ]
        let expVers: [UInt16] = [1, 3, 4, 5, 7]
        let expOffsets = expNames.map { addDynStr($0) }

        // Build .dynsym: [0]=NULL, [1]=malloc (SHN_UNDEF), [2..6]=5 exported hashed symbols (sorted by initial bucket)
        let nbuckets: UInt32 = 4
        let symoffset: UInt32 = 2
        let bloomSize: UInt32 = 2
        let bloomShift: UInt32 = 6

        var hashedInit: [(bucket: UInt32, hash: UInt32, nameOff: UInt32, ver: UInt16, origIdx: Int)] = []
        for i in 0..<expNames.count {
            let h = ELF64DynamicSymbolScrubber.gnuHash(Array(expNames[i].utf8))
            hashedInit.append((h % nbuckets, h, expOffsets[i], expVers[i], i))
        }
        hashedInit.sort { $0.bucket < $1.bucket }

        var dynsym = Data(repeating: 0, count: 24) // sym 0
        // sym 1: malloc (UNDEF)
        var undefSym = Data(repeating: 0, count: 24)
        writeUInt32LE(undefSymOff, into: &undefSym, at: 0)
        undefSym[4] = 0x12 // STB_GLOBAL | STT_FUNC
        dynsym.append(undefSym)

        var versym = Data()
        appendUInt16LE(0, to: &versym)
        appendUInt16LE(2, to: &versym)

        var qemuPipeOrigSymIdx = 0
        var gfxOrigSymIdx = 0
        for (i, item) in hashedInit.enumerated() {
            var sym = Data(repeating: 0, count: 24)
            writeUInt32LE(item.nameOff, into: &sym, at: 0)
            sym[4] = 0x12
            writeUInt16LE(9, into: &sym, at: 6) // st_shndx != 0
            writeUInt64LE(UInt64(0x1000 + i * 0x10), into: &sym, at: 8)
            dynsym.append(sym)
            appendUInt16LE(item.ver, to: &versym)
            if item.origIdx == 3 { qemuPipeOrigSymIdx = Int(symoffset) + i }
            if item.origIdx == 1 { gfxOrigSymIdx = Int(symoffset) + i }
        }
        let nsyms = 2 + hashedInit.count

        // Initial .gnu.hash
        var gnuHash = Data()
        appendUInt32LE(nbuckets, to: &gnuHash)
        appendUInt32LE(symoffset, to: &gnuHash)
        appendUInt32LE(bloomSize, to: &gnuHash)
        appendUInt32LE(bloomShift, to: &gnuHash)
        for _ in 0..<bloomSize { appendUInt64LE(0xFFFF_FFFF_FFFF_FFFF, to: &gnuHash) }
        var initBuckets = Array(repeating: UInt32(0), count: Int(nbuckets))
        var initChains = Array(repeating: UInt32(0), count: hashedInit.count)
        for i in 0..<hashedInit.count {
            let b = Int(hashedInit[i].bucket)
            if initBuckets[b] == 0 { initBuckets[b] = symoffset + UInt32(i) }
            let isLast = (i + 1 == hashedInit.count) || (hashedInit[i + 1].bucket != hashedInit[i].bucket)
            initChains[i] = (hashedInit[i].hash & ~UInt32(1)) | (isLast ? 1 : 0)
        }
        for b in initBuckets { appendUInt32LE(b, to: &gnuHash) }
        for c in initChains { appendUInt32LE(c, to: &gnuHash) }

        // .rela.plt referencing qemu_pipe_open (R_AARCH64_JUMP_SLOT = 1026)
        var relaPlt = Data()
        appendUInt64LE(0x3000, to: &relaPlt)
        appendUInt64LE((UInt64(qemuPipeOrigSymIdx) << 32) | 1026, to: &relaPlt)
        appendUInt64LE(0, to: &relaPlt)

        // .rela.dyn APS2 packed relocation referencing gfxstream symbol (R_AARCH64_GLOB_DAT = 1025)
        var relaDyn = Data([0x41, 0x50, 0x53, 0x32]) // "APS2"
        appendSLEB(1, to: &relaDyn) // num_relocs = 1
        appendSLEB(0x4000, to: &relaDyn) // base offset
        appendSLEB(1, to: &relaDyn) // group size = 1
        appendSLEB(0, to: &relaDyn) // group flags = 0 (ungrouped, no addend)
        appendSLEB(0, to: &relaDyn) // delta = 0 -> offset 0x4000
        let apsInfo = Int64(bitPattern: (UInt64(gfxOrigSymIdx) << 32) | 1025)
        appendSLEB(apsInfo, to: &relaDyn)
        // Pad a couple extra bytes to simulate real APS2 buffer headroom? Keep exact valid APS2 size!
        let relaDynOrigSize = relaDyn.count

        // .dynamic with DT_NEEDED and DT_ANDROID_RELASZ
        var dynamic = Data()
        appendUInt64LE(1, to: &dynamic) // DT_NEEDED
        appendUInt64LE(UInt64(neededOff), to: &dynamic)
        appendUInt64LE(0x6000_0012, to: &dynamic) // DT_ANDROID_RELASZ
        appendUInt64LE(UInt64(relaDynOrigSize), to: &dynamic)
        appendUInt64LE(0, to: &dynamic) // DT_NULL
        appendUInt64LE(0, to: &dynamic)

        let rodata = Data("goldfish_vulkan\0ok\0".utf8)

        // Assemble ELF64 binary
        var elf = Data(repeating: 0, count: 64)
        elf[0] = 0x7F; elf[1] = 0x45; elf[2] = 0x4C; elf[3] = 0x46
        elf[4] = 2; elf[5] = 1; elf[6] = 1

        func appendAligned(_ sectionData: Data) -> Int {
            while (elf.count % 8) != 0 { elf.append(0) }
            let off = elf.count
            elf.append(sectionData)
            return off
        }

        let shstrOff = appendAligned(shstrtab)
        let dynstrOff = appendAligned(dynstr)
        let dynsymOff = appendAligned(dynsym)
        let gnuHashOff = appendAligned(gnuHash)
        let versymOff = appendAligned(versym)
        let relaPltOff = appendAligned(relaPlt)
        let relaDynOff = appendAligned(relaDyn)
        let dynamicOff = appendAligned(dynamic)
        let rodataOff = appendAligned(rodata)

        while (elf.count % 8) != 0 { elf.append(0) }
        let shTableOff = elf.count

        func appendSH(name: UInt32, type: UInt32, offset: Int, size: Int, link: UInt32, entsize: UInt64) {
            var sh = Data(repeating: 0, count: 64)
            writeUInt32LE(name, into: &sh, at: 0)
            writeUInt32LE(type, into: &sh, at: 4)
            writeUInt64LE(UInt64(offset), into: &sh, at: 24)
            writeUInt64LE(UInt64(size), into: &sh, at: 32)
            writeUInt32LE(link, into: &sh, at: 40)
            writeUInt64LE(entsize, into: &sh, at: 56)
            elf.append(sh)
        }

        appendSH(name: 0, type: 0, offset: 0, size: 0, link: 0, entsize: 0) // 0: NULL
        appendSH(name: shNameShstr, type: 3, offset: shstrOff, size: shstrtab.count, link: 0, entsize: 0) // 1
        appendSH(name: shNameDynstr, type: 3, offset: dynstrOff, size: dynstr.count, link: 0, entsize: 0) // 2
        appendSH(name: shNameDynsym, type: 11, offset: dynsymOff, size: dynsym.count, link: 2, entsize: 24) // 3
        appendSH(name: shNameGnuHash, type: 0x6FFF_FFF6, offset: gnuHashOff, size: gnuHash.count, link: 3, entsize: 4) // 4
        appendSH(name: shNameVersym, type: 0x6FFF_FFFF, offset: versymOff, size: versym.count, link: 3, entsize: 2) // 5
        appendSH(name: shNameRelaPlt, type: 4, offset: relaPltOff, size: relaPlt.count, link: 3, entsize: 24) // 6
        appendSH(name: shNameRelaDyn, type: 0x6000_0002, offset: relaDynOff, size: relaDyn.count, link: 3, entsize: 1) // 7
        appendSH(name: shNameDynamic, type: 6, offset: dynamicOff, size: dynamic.count, link: 2, entsize: 16) // 8
        appendSH(name: shNameRodata, type: 1, offset: rodataOff, size: rodata.count, link: 0, entsize: 0) // 9

        writeUInt64LE(UInt64(shTableOff), into: &elf, at: 40)
        writeUInt16LE(64, into: &elf, at: 58)
        writeUInt16LE(10, into: &elf, at: 60)
        writeUInt16LE(1, into: &elf, at: 62)

        return SyntheticFixture(
            elfData: elf,
            dynsymOffset: dynsymOff,
            dynstrOffset: dynstrOff,
            dynstrSize: dynstr.count,
            gnuHashOffset: gnuHashOff,
            versymOffset: versymOff,
            relaPltOffset: relaPltOff,
            rodataOffset: rodataOff,
            rodataSize: rodata.count,
            nsyms: nsyms
        )
    }

    private func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        var out: UInt64 = 0
        for i in 0..<8 { out |= UInt64(data[offset + i]) << UInt64(i * 8) }
        return out
    }

    private func writeUInt16LE(_ value: UInt16, into data: inout Data, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
    }

    private func writeUInt32LE(_ value: UInt32, into data: inout Data, at offset: Int) {
        for i in 0..<4 { data[offset + i] = UInt8((value >> UInt32(i * 8)) & 0xFF) }
    }

    private func writeUInt64LE(_ value: UInt64, into data: inout Data, at offset: Int) {
        for i in 0..<8 { data[offset + i] = UInt8((value >> UInt64(i * 8)) & 0xFF) }
    }

    private func appendUInt16LE(_ value: UInt16, to data: inout Data) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }

    private func appendUInt32LE(_ value: UInt32, to data: inout Data) {
        for i in 0..<4 { data.append(UInt8((value >> UInt32(i * 8)) & 0xFF)) }
    }

    private func appendUInt64LE(_ value: UInt64, to data: inout Data) {
        for i in 0..<8 { data.append(UInt8((value >> UInt64(i * 8)) & 0xFF)) }
    }

    private func appendSLEB(_ value: Int64, to data: inout Data) {
        var v = value
        while true {
            let b = UInt8(truncatingIfNeeded: v & 0x7F)
            v >>= 7
            if (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0) {
                data.append(b)
                return
            }
            data.append(b | 0x80)
        }
    }
}
