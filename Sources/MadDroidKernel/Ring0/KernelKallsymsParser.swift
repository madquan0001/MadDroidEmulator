import Foundation
import MadDroidDomain

public struct KernelSymbolEntry: Sendable, Equatable {
    public let name: String
    public let typeCharacter: Character
    public let virtualAddress: UInt64
    public let fileOffset: Int
}

public struct KernelKallsymsTable: Sendable {
    public let relativeBase: UInt64
    public let symbolCount: Int
    public let symbolsByName: [String: [KernelSymbolEntry]]
    public let allSymbols: [KernelSymbolEntry]

    public func resolveUniqueOffset(_ name: String) -> Int? {
        guard let matches = symbolsByName[name], let first = matches.first else {
            return nil
        }
        return first.fileOffset
    }

    public func resolveOffset(_ name: String, near anchorName: String, maxDistance: Int) -> Int? {
        guard let anchor = resolveUniqueOffset(anchorName),
              let candidates = symbolsByName[name] else {
            return nil
        }
        for candidate in candidates {
            if abs(candidate.fileOffset - anchor) <= maxDistance {
                return candidate.fileOffset
            }
        }
        return nil
    }

    public func findZeroFilledExecutableTextCave(in image: Data, minimumBytes: Int) -> Range<Int>? {
        guard let etextOffset = resolveUniqueOffset("_etext"),
              etextOffset > 0,
              etextOffset <= image.count else {
            return nil
        }
        var highestBeforeEtext = 0
        for sym in allSymbols {
            if sym.fileOffset < etextOffset && sym.fileOffset > highestBeforeEtext {
                highestBeforeEtext = sym.fileOffset
            }
        }
        guard highestBeforeEtext > 0 else {
            return nil
        }
        // Must be 4 KiB page-aligned so ADRP/ADD PC-relative calculations inside the stub stay KASLR-invariant.
        let caveStart = (highestBeforeEtext + 0xFFF) & ~0xFFF
        guard caveStart < etextOffset, (etextOffset - caveStart) >= minimumBytes else {
            return nil
        }
        for idx in caveStart..<etextOffset {
            if image[idx] != 0 {
                return nil
            }
        }
        return caveStart..<etextOffset
    }
}

public struct KernelKallsymsParser: Sendable {
    public init() {}

    public func parse(imageData: Data) -> KernelKallsymsTable? {
        let totalBytes = imageData.count
        guard totalBytes > 0x10_0000 else {
            return nil
        }

        return imageData.withUnsafeBytes { raw in
            guard let basePtr = raw.baseAddress else {
                return nil
            }
            let bytes = basePtr.assumingMemoryBound(to: UInt8.self)

            // Scan 8-byte aligned slots for Linux CONFIG_KALLSYMS_BASE_RELATIVE header:
            // [kallsyms_offsets: num_syms * Int32] [kallsyms_relative_base: UInt64] [kallsyms_num_syms: UInt64]
            var offset = 0x10_0000
            let limit = totalBytes - 0x4_0000
            while offset < limit {
                let relBase = readUInt64LE(bytes, at: offset)
                if (relBase & 0xFFFF_FF00_001F_FFFF) == 0xFFFF_FF00_0000_0000 {
                    let numSyms64 = readUInt64LE(bytes, at: offset + 8)
                    if numSyms64 >= 10_000 && numSyms64 <= 400_000 {
                        let numSyms = Int(numSyms64)
                        let offsetsStart = offset - (numSyms * 4)
                        if offsetsStart > 0,
                           let table = tryDecodeTable(
                               bytes: bytes,
                               totalBytes: totalBytes,
                               offsetsStart: offsetsStart,
                               relBase: relBase,
                               numSyms: numSyms,
                               namesStart: offset + 16
                           ) {
                            return table
                        }
                    }
                }
                offset += 8
            }
            return nil
        }
    }

    private func tryDecodeTable(
        bytes: UnsafePointer<UInt8>,
        totalBytes: Int,
        offsetsStart: Int,
        relBase: UInt64,
        numSyms: Int,
        namesStart: Int
    ) -> KernelKallsymsTable? {
        // 1. Walk kallsyms_names (length-prefixed compressed symbol tokens)
        var cursor = namesStart
        var nameSlices: [(start: Int, length: Int)] = []
        nameSlices.reserveCapacity(numSyms)

        for _ in 0..<numSyms {
            guard cursor < totalBytes else {
                return nil
            }
            var entryLen = Int(bytes[cursor])
            cursor += 1
            if (entryLen & 0x80) != 0 {
                guard cursor < totalBytes else {
                    return nil
                }
                entryLen = (entryLen & 0x7F) | (Int(bytes[cursor]) << 7)
                cursor += 1
            }
            guard entryLen > 0, entryLen <= 255, cursor + entryLen <= totalBytes else {
                return nil
            }
            nameSlices.append((start: cursor, length: entryLen))
            cursor += entryLen
        }

        // 2. Locate kallsyms_markers (aligned to 8 bytes; Linux 5.x/6.1 uses UInt32 markers, 1 per 256 symbols)
        let markersStart = alignUp8(cursor)
        let markerCount = (numSyms + 255) / 256
        guard markersStart + (markerCount * 4) + 1024 <= totalBytes else {
            return nil
        }
        guard readUInt32LE(bytes, at: markersStart) == 0 else {
            return nil
        }
        var prevMarker: UInt32 = 0
        for idx in 1..<min(markerCount, 16) {
            let cur = readUInt32LE(bytes, at: markersStart + (idx * 4))
            if cur <= prevMarker {
                return nil
            }
            prevMarker = cur
        }

        // 3. Locate kallsyms_token_table (directly after markers in Linux 6.1, or after seqs_of_names in Linux 6.2+)
        let afterMarkers = alignUp8(markersStart + (markerCount * 4))
        let afterSeqs = alignUp8(afterMarkers + (numSyms * 4))

        let tokens: [String]
        if let directTokens = tryDecodeTokenTable(bytes: bytes, totalBytes: totalBytes, tokenTableStart: afterMarkers) {
            tokens = directTokens
        } else if let seqsTokens = tryDecodeTokenTable(bytes: bytes, totalBytes: totalBytes, tokenTableStart: afterSeqs) {
            tokens = seqsTokens
        } else {
            return nil
        }

        // 4. Decode all symbols
        var symbolsByName: [String: [KernelSymbolEntry]] = [:]
        symbolsByName.reserveCapacity(numSyms)
        var allSymbols: [KernelSymbolEntry] = []
        allSymbols.reserveCapacity(numSyms)

        for idx in 0..<numSyms {
            let slice = nameSlices[idx]
            var expanded = ""
            expanded.reserveCapacity(32)
            for bIdx in 0..<slice.length {
                let tokenByte = Int(bytes[slice.start + bIdx])
                expanded.append(tokens[tokenByte])
            }
            guard let typeChar = expanded.first else {
                continue
            }
            let symName = String(expanded.dropFirst())
            let rel = readInt32LE(bytes, at: offsetsStart + (idx * 4))
            let va: UInt64
            if rel >= 0 {
                va = relBase &+ UInt64(rel)
            } else {
                // Linux scripts/kallsyms.c negative relative encoding: relative_base - 1 - rel
                va = relBase &- 1 &- UInt64(bitPattern: Int64(rel))
            }
            guard va >= relBase else {
                continue
            }
            let fileOffU64 = va - relBase
            guard fileOffU64 <= UInt64(totalBytes) else {
                continue
            }
            let entry = KernelSymbolEntry(
                name: symName,
                typeCharacter: typeChar,
                virtualAddress: va,
                fileOffset: Int(fileOffU64)
            )
            allSymbols.append(entry)
            symbolsByName[symName, default: []].append(entry)
        }

        guard symbolsByName["_etext"] != nil else {
            return nil
        }

        return KernelKallsymsTable(
            relativeBase: relBase,
            symbolCount: numSyms,
            symbolsByName: symbolsByName,
            allSymbols: allSymbols
        )
    }

    private func tryDecodeTokenTable(
        bytes: UnsafePointer<UInt8>,
        totalBytes: Int,
        tokenTableStart: Int
    ) -> [String]? {
        var cursor = tokenTableStart
        var offsets: [Int] = []
        offsets.reserveCapacity(256)
        var tokens: [String] = []
        tokens.reserveCapacity(256)

        for _ in 0..<256 {
            guard cursor < totalBytes else {
                return nil
            }
            offsets.append(cursor - tokenTableStart)
            let strStart = cursor
            while cursor < totalBytes && bytes[cursor] != 0 {
                let ch = bytes[cursor]
                if ch < 0x20 || ch > 0x7E {
                    return nil
                }
                cursor += 1
            }
            guard cursor < totalBytes else {
                return nil
            }
            let len = cursor - strStart
            guard len <= 64 else {
                return nil
            }
            let buf = UnsafeBufferPointer(start: bytes.advanced(by: strStart), count: len)
            let token = String(decoding: buf, as: UTF8.self)
            tokens.append(token)
            cursor += 1
        }

        // Verify kallsyms_token_index immediately follows (8-byte aligned UInt16[256])
        let tokenIndexStart = alignUp8(cursor)
        guard tokenIndexStart + 512 <= totalBytes else {
            return nil
        }
        for idx in 0..<256 {
            let stored = Int(readUInt16LE(bytes, at: tokenIndexStart + (idx * 2)))
            if stored != offsets[idx] {
                return nil
            }
        }
        return tokens
    }

    private func alignUp8(_ value: Int) -> Int {
        (value + 7) & ~7
    }

    private func readUInt16LE(_ bytes: UnsafePointer<UInt8>, at offset: Int) -> UInt16 {
        var value: UInt16 = 0
        memcpy(&value, bytes.advanced(by: offset), 2)
        return UInt16(littleEndian: value)
    }

    private func readUInt32LE(_ bytes: UnsafePointer<UInt8>, at offset: Int) -> UInt32 {
        var value: UInt32 = 0
        memcpy(&value, bytes.advanced(by: offset), 4)
        return UInt32(littleEndian: value)
    }

    private func readInt32LE(_ bytes: UnsafePointer<UInt8>, at offset: Int) -> Int32 {
        var value: Int32 = 0
        memcpy(&value, bytes.advanced(by: offset), 4)
        return Int32(littleEndian: value)
    }

    private func readUInt64LE(_ bytes: UnsafePointer<UInt8>, at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        memcpy(&value, bytes.advanced(by: offset), 8)
        return UInt64(littleEndian: value)
    }
}
