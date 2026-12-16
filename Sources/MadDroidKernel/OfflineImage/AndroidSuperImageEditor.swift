import CryptoKit
import Foundation
import MadDroidDomain

public struct ExtractedSuperPartition: Sendable {
    public let name: String
    public let attributes: UInt32
    public let groupIndex: UInt32
    public let fileURL: URL
    public let originalFileSystemBytes: UInt64
    public let isEROFS: Bool
}

public struct ExtractedSuperLayout: Sendable {
    public let sourceSystemImageURL: URL
    public let workDirectoryURL: URL
    public let superPartitionOffset: UInt64
    public let vbmetaPartitionOffset: UInt64
    public let vbmetaPartitionSize: UInt64
    public let originalGPTHeader: Data
    public let originalGPTEntries: Data
    public let originalGeometryBytes: Data
    public let originalLPHeaderBytes: Data
    public let originalLPTablesBytes: Data
    public let partitions: [ExtractedSuperPartition]
}

public struct BakedSuperImageResult: Sendable {
    public let outputSystemImageURL: URL
    public let vbmetaSize: Int
    public let vbmetaSHA256Hex: String
}

public struct SinglePartitionGPTLayout: Sendable, Equatable {
    public let totalDiskBytes: UInt64
    public let partitionByteOffset: UInt64
    public let partitionByteSize: UInt64
    public let sectorSize: UInt64

    public init(
        totalDiskBytes: UInt64,
        partitionByteOffset: UInt64,
        partitionByteSize: UInt64,
        sectorSize: UInt64
    ) {
        self.totalDiskBytes = totalDiskBytes
        self.partitionByteOffset = partitionByteOffset
        self.partitionByteSize = partitionByteSize
        self.sectorSize = sectorSize
    }
}

/// Pure-Swift GPT + Android Dynamic Partition (`liblp` v10) + AVB2 `vbmeta` + EROFS inline editor.
/// Zero external `lpunpack` / `lpmake` / `sgdisk` / `avbtool` dependencies; streams large partitions in 8 MiB chunks.
public struct AndroidSuperImageEditor: Sendable {
    private static let sectorSize: UInt64 = 512
    private static let oneMiB: UInt64 = 1_048_576
    private static let chunkBytes: Int = 8 * 1024 * 1024
    private static let lpGeometryMagic: UInt32 = 0x616C_4467
    private static let lpHeaderMagic: UInt32 = 0x414C_5030
    private static let lpGeometrySize: Int = 4096
    private static let lpHeaderSize: Int = 128

    public init() {}

    /// Returns `true` if the given `system.img` is a GPT disk image containing an Android `super` partition.
    public func isAndroidSuperGPTImage(at imageURL: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: imageURL) else {
            return false
        }
        defer { try? handle.close() }
        do {
            try handle.seek(toOffset: Self.sectorSize)
            guard let hdr = try handle.read(upToCount: 92), hdr.count == 92 else {
                return false
            }
            guard hdr.prefix(8) == Data("EFI PART".utf8) else {
                return false
            }
            let partLBA = readUInt64LE(hdr, at: 72)
            let numParts = readUInt32LE(hdr, at: 80)
            let entrySize = readUInt32LE(hdr, at: 84)
            guard numParts > 0, entrySize >= 128, numParts <= 128 else {
                return false
            }
            for idx in 0..<Int(numParts) {
                try handle.seek(toOffset: partLBA * Self.sectorSize + UInt64(idx) * UInt64(entrySize))
                guard let ent = try handle.read(upToCount: Int(entrySize)), ent.count == Int(entrySize) else {
                    break
                }
                if ent.prefix(16).allSatisfy({ $0 == 0 }) {
                    continue
                }
                let name = decodeUTF16LEName(ent.subdata(in: 56..<128))
                if name == "super" {
                    let firstLBA = readUInt64LE(ent, at: 32)
                    try handle.seek(toOffset: firstLBA * Self.sectorSize + 0x1000)
                    if let geoMagicData = try handle.read(upToCount: 4), geoMagicData.count == 4 {
                        return readUInt32LE(geoMagicData, at: 0) == Self.lpGeometryMagic
                    }
                }
            }
            return false
        } catch {
            return false
        }
    }

    /// Extracts all logical partitions inside `system.img`'s `super` partition into `workDirectoryURL`.
    public func extractSuperPartitions(
        from systemImageURL: URL,
        into workDirectoryURL: URL
    ) throws -> ExtractedSuperLayout {
        try FileManager.default.createDirectory(at: workDirectoryURL, withIntermediateDirectories: true)
        let handle = try FileHandle(forReadingFrom: systemImageURL)
        defer { try? handle.close() }

        try handle.seek(toOffset: Self.sectorSize)
        guard let gptHeader = try handle.read(upToCount: 92), gptHeader.count == 92,
              gptHeader.prefix(8) == Data("EFI PART".utf8) else {
            throw MadDroidError.invalidConfiguration(
                field: "system.img",
                reason: "Missing valid EFI GPT header in '\(systemImageURL.path)'"
            )
        }

        let partLBA = readUInt64LE(gptHeader, at: 72)
        let numParts = Int(readUInt32LE(gptHeader, at: 80))
        let entrySize = Int(readUInt32LE(gptHeader, at: 84))
        try handle.seek(toOffset: partLBA * Self.sectorSize)
        guard let gptEntries = try handle.read(upToCount: numParts * entrySize),
              gptEntries.count == numParts * entrySize else {
            throw MadDroidError.ioFailure(
                path: systemImageURL.path,
                operation: "read_gpt_entries",
                reason: "Truncated GPT partition entry array"
            )
        }

        var superOffset: UInt64?
        var vbmetaOffset: UInt64?
        var vbmetaSize: UInt64 = 0

        for idx in 0..<numParts {
            let base = idx * entrySize
            let ent = gptEntries.subdata(in: base..<(base + entrySize))
            if ent.prefix(16).allSatisfy({ $0 == 0 }) { continue }
            let name = decodeUTF16LEName(ent.subdata(in: 56..<128))
            let firstLBA = readUInt64LE(ent, at: 32)
            let lastLBA = readUInt64LE(ent, at: 40)
            let byteOffset = firstLBA * Self.sectorSize
            let byteSize = (lastLBA - firstLBA + 1) * Self.sectorSize
            if name == "super" {
                superOffset = byteOffset
            } else if name == "vbmeta" {
                vbmetaOffset = byteOffset
                vbmetaSize = byteSize
            }
        }

        guard let resolvedSuperOffset = superOffset, let resolvedVbmetaOffset = vbmetaOffset else {
            throw MadDroidError.invalidConfiguration(
                field: "system.img",
                reason: "GPT table must contain both 'vbmeta' and 'super' partitions"
            )
        }

        try handle.seek(toOffset: resolvedSuperOffset + 0x1000)
        guard let geometry = try handle.read(upToCount: 52), geometry.count == 52,
              readUInt32LE(geometry, at: 0) == Self.lpGeometryMagic else {
            throw MadDroidError.invalidConfiguration(
                field: "super",
                reason: "Invalid Android LpMetadataGeometry magic"
            )
        }

        let headerOffset = resolvedSuperOffset + 0x3000
        try handle.seek(toOffset: headerOffset)
        guard let lpHeader = try handle.read(upToCount: Self.lpHeaderSize), lpHeader.count == Self.lpHeaderSize,
              readUInt32LE(lpHeader, at: 0) == Self.lpHeaderMagic else {
            throw MadDroidError.invalidConfiguration(
                field: "super",
                reason: "Invalid Android LpMetadataHeader magic"
            )
        }

        let tablesSize = Int(readUInt32LE(lpHeader, at: 44))
        guard let lpTables = try handle.read(upToCount: tablesSize), lpTables.count == tablesSize else {
            throw MadDroidError.ioFailure(
                path: systemImageURL.path,
                operation: "read_lp_tables",
                reason: "Truncated LpMetadata tables"
            )
        }

        let partDescOff = Int(readUInt32LE(lpHeader, at: 80))
        let partCount = Int(readUInt32LE(lpHeader, at: 84))
        let partEntrySz = Int(readUInt32LE(lpHeader, at: 88))
        let extDescOff = Int(readUInt32LE(lpHeader, at: 92))
        let extCount = Int(readUInt32LE(lpHeader, at: 96))
        let extEntrySz = Int(readUInt32LE(lpHeader, at: 100))

        struct RawExtent {
            let numSectors: UInt64
            let targetData: UInt64
        }
        var extents: [RawExtent] = []
        for idx in 0..<extCount {
            let base = extDescOff + idx * extEntrySz
            let numSec = readUInt64LE(lpTables, at: base)
            let targetData = readUInt64LE(lpTables, at: base + 12)
            extents.append(RawExtent(numSectors: numSec, targetData: targetData))
        }

        var extracted: [ExtractedSuperPartition] = []
        for idx in 0..<partCount {
            let base = partDescOff + idx * partEntrySz
            let nameBytes = lpTables.subdata(in: base..<(base + 36))
            let name = decodeASCIIZ(nameBytes)
            let attrs = readUInt32LE(lpTables, at: base + 36)
            let firstExt = Int(readUInt32LE(lpTables, at: base + 40))
            let numExt = Int(readUInt32LE(lpTables, at: base + 44))
            let groupIdx = readUInt32LE(lpTables, at: base + 48)

            guard numExt == 1, firstExt < extents.count else {
                throw MadDroidError.invalidConfiguration(
                    field: "super.\(name)",
                    reason: "Expected single contiguous extent for logical partition '\(name)' (got \(numExt))"
                )
            }

            let ext = extents[firstExt]
            let partStart = resolvedSuperOffset + ext.targetData * Self.sectorSize
            let rawPartBytes = ext.numSectors * Self.sectorSize

            // Detect filesystem type and strip trailing AVB hashtree/footer so ext4/erofs tools see clean FS bytes.
            try handle.seek(toOffset: partStart)
            let head4K = try handle.read(upToCount: 4096)
            let isEROFS: Bool
            if let head = head4K, head.count >= 0x404,
               head[0x400] == 0xE2 && head[0x401] == 0xE1 && head[0x402] == 0xF5 && head[0x403] == 0xE0 {
                isEROFS = true
            } else {
                isEROFS = false
            }

            var fsSize = rawPartBytes
            if rawPartBytes >= 64 {
                try handle.seek(toOffset: partStart + rawPartBytes - 64)
                if let avbf = try handle.read(upToCount: 64), avbf.count == 64, avbf.prefix(4) == Data("AVBf".utf8) {
                    let origSize = readUInt64BE(avbf, at: 12)
                    if origSize > 0 && origSize <= rawPartBytes {
                        fsSize = origSize
                    }
                }
            }

            let outURL = workDirectoryURL.appendingPathComponent("\(name).img")
            try streamCopy(
                from: handle,
                sourceOffset: partStart,
                byteCount: fsSize,
                toFileAt: outURL
            )

            extracted.append(
                ExtractedSuperPartition(
                    name: name,
                    attributes: attrs,
                    groupIndex: groupIdx,
                    fileURL: outURL,
                    originalFileSystemBytes: fsSize,
                    isEROFS: isEROFS
                )
            )
        }

        return ExtractedSuperLayout(
            sourceSystemImageURL: systemImageURL,
            workDirectoryURL: workDirectoryURL,
            superPartitionOffset: resolvedSuperOffset,
            vbmetaPartitionOffset: resolvedVbmetaOffset,
            vbmetaPartitionSize: vbmetaSize,
            originalGPTHeader: gptHeader,
            originalGPTEntries: gptEntries,
            originalGeometryBytes: geometry,
            originalLPHeaderBytes: lpHeader,
            originalLPTablesBytes: lpTables,
            partitions: extracted
        )
    }

    /// Patches `/etc/build.prop` in-place inside an uncompressed inline `system_dlkm` EROFS image
    /// without altering any EROFS SELinux xattrs, timestamps, or kernel modules.
    public func patchSystemDlkmErofsBuildProp(
        erofsURL: URL,
        transform: (String) -> String
    ) throws {
        var data = try Data(contentsOf: erofsURL)
        guard data.count >= 2048,
              readUInt32LE(data, at: 1024) == 0xE0F5_E1E2 else {
            throw MadDroidError.invalidConfiguration(
                field: "system_dlkm",
                reason: "Invalid EROFS superblock magic at '\(erofsURL.path)'"
            )
        }

        let marker = Data("ro.system_dlkm.build.".utf8)
        guard let markerRange = data.range(of: marker) else {
            return
        }

        // Locate the 32-byte aligned compact EROFS inline inode header directly preceding etc/build.prop.
        let searchStart = max(4096, (markerRange.lowerBound - 2048) & ~0x1F)
        let searchEnd = markerRange.lowerBound & ~0x1F
        var foundInodeOffset: Int?
        var foundDataOffset: Int = 0
        var foundOrigSize: Int = 0

        for cand in stride(from: searchEnd, through: searchStart, by: -32) {
            let iFormat = readUInt16LE(data, at: cand)
            let iXattrIcount = Int(readUInt16LE(data, at: cand + 2))
            let iMode = readUInt16LE(data, at: cand + 4)
            let iSize = Int(readUInt32LE(data, at: cand + 8))
            // Compact inode (bit 0 == 0), flat_inline layout (bits 1..3 == 2 => 0x4), regular file 0100644
            if (iFormat & 0x0F) == 0x04 && iMode == 0o100644 && iSize >= 128 && iSize <= 4000 {
                let xattrBytes = iXattrIcount > 0 ? (12 + (iXattrIcount - 1) * 4) : 0
                let dOff = cand + 32 + xattrBytes
                if dOff <= markerRange.lowerBound && markerRange.upperBound <= (dOff + iSize) && (dOff + iSize) <= data.count {
                    foundInodeOffset = cand
                    foundDataOffset = dOff
                    foundOrigSize = iSize
                    break
                }
            }
        }

        guard let inodeOffset = foundInodeOffset else {
            throw MadDroidError.invalidConfiguration(
                field: "system_dlkm",
                reason: "Could not locate compact EROFS inline inode for /etc/build.prop"
            )
        }

        let origSlice = data.subdata(in: foundDataOffset..<(foundDataOffset + foundOrigSize))
        guard let origText = String(data: origSlice, encoding: .utf8) else {
            return
        }
        var updatedText = transform(origText)
        var updatedBytes = Data(updatedText.utf8)

        // If synchronized output exceeds inline slot, strip pure comment lines to fit cleanly in-place.
        if updatedBytes.count > foundOrigSize {
            let stripped = updatedText
                .split(separator: "\n", omittingEmptySubsequences: false)
                .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("#") && !$0.isEmpty }
                .joined(separator: "\n") + "\n"
            updatedText = stripped
            updatedBytes = Data(updatedText.utf8)
        }

        guard updatedBytes.count <= foundOrigSize else {
            throw MadDroidError.kernelPatchOverflow(
                slotBytes: foundOrigSize,
                replacementBytes: updatedBytes.count
            )
        }

        // Write updated bytes, zero any freed trailing bytes, and update compact inode i_size (offset +8).
        data.replaceSubrange(foundDataOffset..<(foundDataOffset + updatedBytes.count), with: updatedBytes)
        if updatedBytes.count < foundOrigSize {
            let zeros = Data(repeating: 0, count: foundOrigSize - updatedBytes.count)
            data.replaceSubrange((foundDataOffset + updatedBytes.count)..<(foundDataOffset + foundOrigSize), with: zeros)
        }
        writeUInt32LE(UInt32(updatedBytes.count), into: &data, at: inodeOffset + 8)
        try data.write(to: erofsURL, options: .atomic)
    }

    /// Repacks the modified logical partitions into a complete bootable GPT + `vbmeta` + `super` `system.img`.
    /// Pass `gptSectorSize: 4096` for UFS 4K-native logical block devices (`ufs-lu`).
    public func repackSuperImage(
        layout: ExtractedSuperLayout,
        outputSystemImageURL: URL,
        gptSectorSize: UInt64 = 512
    ) throws -> BakedSuperImageResult {
        precondition(gptSectorSize == 512 || gptSectorSize == 4096, "Unsupported GPT logical sector size")

        // 1. Measure aligned 1 MiB sizes for every logical partition
        var alignedSizes: [UInt64] = []
        var totalLogicalBytes: UInt64 = 0
        for part in layout.partitions {
            let attrs = try FileManager.default.attributesOfItem(atPath: part.fileURL.path)
            guard let rawSize = attrs[.size] as? NSNumber else {
                throw MadDroidError.ioFailure(
                    path: part.fileURL.path,
                    operation: "stat_partition",
                    reason: "Unable to read partition file size"
                )
            }
            let rawU64 = rawSize.uint64Value
            let aligned = ((rawU64 + Self.oneMiB - 1) / Self.oneMiB) * Self.oneMiB
            alignedSizes.append(aligned)
            totalLogicalBytes += aligned
        }

        // Super layout: 1 MiB reserved+metadata header + logical partitions + 2 MiB safety tail
        // Note: Android LpMetadata extents ALWAYS count 512-byte sectors regardless of outer disk LBS.
        let firstLogicalBytes = Self.oneMiB
        let superByteSize = firstLogicalBytes + totalLogicalBytes + (2 * Self.oneMiB)
        let superFirstLBA = layout.superPartitionOffset / gptSectorSize
        let superLastLBA = (layout.superPartitionOffset + superByteSize) / gptSectorSize - 1
        let entriesSectorCount = max(UInt64(1), UInt64(layout.originalGPTEntries.count) / gptSectorSize)
        // Align total disk size to 1 MiB boundary with room for backup GPT entries + header
        let minEndBytes = layout.superPartitionOffset + superByteSize + (entriesSectorCount + 2) * gptSectorSize
        let totalDiskBytes = ((minEndBytes + Self.oneMiB - 1) / Self.oneMiB) * Self.oneMiB
        let totalDiskLBAs = totalDiskBytes / gptSectorSize

        // 2. Build updated LpMetadata tables & header
        var lpHeader = layout.originalLPHeaderBytes
        var lpTables = layout.originalLPTablesBytes
        let partDescOff = Int(readUInt32LE(lpHeader, at: 80))
        let partEntrySz = Int(readUInt32LE(lpHeader, at: 88))
        let extDescOff = Int(readUInt32LE(lpHeader, at: 92))
        let extEntrySz = Int(readUInt32LE(lpHeader, at: 100))
        let grpDescOff = Int(readUInt32LE(lpHeader, at: 104))
        let grpCount = Int(readUInt32LE(lpHeader, at: 108))
        let grpEntrySz = Int(readUInt32LE(lpHeader, at: 112))
        let blkDescOff = Int(readUInt32LE(lpHeader, at: 116))
        let blkEntrySz = Int(readUInt32LE(lpHeader, at: 124))

        var cursorSectors = firstLogicalBytes / Self.sectorSize
        var partWriteOffsetsInDisk: [UInt64] = []

        for (idx, _) in layout.partitions.enumerated() {
            let pBase = partDescOff + idx * partEntrySz
            let firstExt = Int(readUInt32LE(lpTables, at: pBase + 40))
            let eBase = extDescOff + firstExt * extEntrySz
            let numSectors = alignedSizes[idx] / Self.sectorSize
            writeUInt64LE(numSectors, into: &lpTables, at: eBase + 0)
            writeUInt64LE(cursorSectors, into: &lpTables, at: eBase + 12)
            partWriteOffsetsInDisk.append(layout.superPartitionOffset + cursorSectors * Self.sectorSize)
            cursorSectors += numSectors
        }

        // Update dynamic partition group maximum_size to match new totalLogicalBytes
        for gIdx in 0..<grpCount {
            let gBase = grpDescOff + gIdx * grpEntrySz
            let existingMax = readUInt64LE(lpTables, at: gBase + 40)
            if existingMax > 0 {
                writeUInt64LE(totalLogicalBytes, into: &lpTables, at: gBase + 40)
            }
        }

        // Update super block_device size
        writeUInt64LE(superByteSize, into: &lpTables, at: blkDescOff + 16)
        _ = blkEntrySz

        // Recompute LpMetadataHeader tables_checksum (offset 48) and header_checksum (offset 12)
        let tablesDigest = Data(SHA256.hash(data: lpTables))
        lpHeader.replaceSubrange(48..<80, with: tablesDigest)
        lpHeader.replaceSubrange(12..<44, with: Data(repeating: 0, count: 32))
        let headerDigest = Data(SHA256.hash(data: lpHeader))
        lpHeader.replaceSubrange(12..<44, with: headerDigest)

        let maxMetaSize = Int(readUInt32LE(layout.originalGeometryBytes, at: 40))
        var geometryPadded = Data(repeating: 0, count: Self.lpGeometrySize)
        geometryPadded.replaceSubrange(0..<layout.originalGeometryBytes.count, with: layout.originalGeometryBytes)

        // 3. Build clean 4096-byte unsigned AVB2 vbmeta image (256-byte header + 3840-byte aux block,
        //    flags=3: HASHTREE_DISABLED | VERIFICATION_DISABLED) so ro.boot.vbmeta.size=4096 matches real devices.
        let vbmeta4096 = buildDisabledVerificationVbmetaHeader()
        let vbmetaDigestHex = SHA256.hash(data: vbmeta4096).map { String(format: "%02x", $0) }.joined()

        // 4. Build updated GPT entries + primary & backup GPT headers (supporting 512B or 4096B native sectors)
        var gptEntries = layout.originalGPTEntries
        let numParts = Int(readUInt32LE(layout.originalGPTHeader, at: 80))
        let entrySize = Int(readUInt32LE(layout.originalGPTHeader, at: 84))
        for idx in 0..<numParts {
            let base = idx * entrySize
            let ent = gptEntries.subdata(in: base..<(base + entrySize))
            if ent.prefix(16).allSatisfy({ $0 == 0 }) { continue }
            let name = decodeUTF16LEName(ent.subdata(in: 56..<128))
            if name == "super" {
                writeUInt64LE(superFirstLBA, into: &gptEntries, at: base + 32)
                writeUInt64LE(superLastLBA, into: &gptEntries, at: base + 40)
            } else if gptSectorSize != Self.sectorSize {
                let origFirstBytes = readUInt64LE(ent, at: 32) * Self.sectorSize
                let origEndBytes = (readUInt64LE(ent, at: 40) + 1) * Self.sectorSize
                let scaledFirst = origFirstBytes / gptSectorSize
                let scaledLast = max(scaledFirst, (origEndBytes / gptSectorSize) - 1)
                writeUInt64LE(scaledFirst, into: &gptEntries, at: base + 32)
                writeUInt64LE(scaledLast, into: &gptEntries, at: base + 40)
            }
        }

        let entriesCRC = crc32IEEE(gptEntries)
        let firstUsableLBA: UInt64 = 2 + entriesSectorCount
        let backupEntriesLBA = totalDiskLBAs - entriesSectorCount - 1
        let backupHeaderLBA = totalDiskLBAs - 1
        let lastUsableLBA = backupEntriesLBA - 1

        var primaryGPT = layout.originalGPTHeader
        writeUInt64LE(1, into: &primaryGPT, at: 24)                  // my_lba
        writeUInt64LE(backupHeaderLBA, into: &primaryGPT, at: 32)    // alternate_lba
        writeUInt64LE(firstUsableLBA, into: &primaryGPT, at: 40)     // first_usable_lba
        writeUInt64LE(lastUsableLBA, into: &primaryGPT, at: 48)      // last_usable_lba
        writeUInt64LE(2, into: &primaryGPT, at: 72)                  // partition_entry_lba
        writeUInt32LE(entriesCRC, into: &primaryGPT, at: 88)
        writeUInt32LE(0, into: &primaryGPT, at: 16)
        writeUInt32LE(crc32IEEE(primaryGPT), into: &primaryGPT, at: 16)

        var backupGPT = primaryGPT
        writeUInt64LE(backupHeaderLBA, into: &backupGPT, at: 24)
        writeUInt64LE(1, into: &backupGPT, at: 32)
        writeUInt64LE(backupEntriesLBA, into: &backupGPT, at: 72)
        writeUInt32LE(0, into: &backupGPT, at: 16)
        writeUInt32LE(crc32IEEE(backupGPT), into: &backupGPT, at: 16)

        // 5. Write output disk image via sparse pre-sizing + streaming chunks
        let fm = FileManager.default
        if fm.fileExists(atPath: outputSystemImageURL.path) {
            try fm.removeItem(at: outputSystemImageURL)
        }
        fm.createFile(atPath: outputSystemImageURL.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: outputSystemImageURL)
        defer { try? outHandle.close() }

        // Preserve protective MBR (LBA 0) from source system.img and update sector count for target LBS
        let srcHandle = try FileHandle(forReadingFrom: layout.sourceSystemImageURL)
        defer { try? srcHandle.close() }
        guard var mbr = try srcHandle.read(upToCount: Int(Self.sectorSize)), mbr.count == Int(Self.sectorSize) else {
            throw MadDroidError.ioFailure(
                path: layout.sourceSystemImageURL.path,
                operation: "read_mbr",
                reason: "Failed reading protective MBR"
            )
        }
        let mbrSectors = UInt32(min(totalDiskLBAs - 1, UInt64(UInt32.max)))
        writeUInt32LE(mbrSectors, into: &mbr, at: 458)

        try outHandle.truncate(atOffset: totalDiskBytes)
        try outHandle.seek(toOffset: 0)
        try outHandle.write(contentsOf: mbr)
        try outHandle.seek(toOffset: gptSectorSize)
        try outHandle.write(contentsOf: primaryGPT)
        try outHandle.seek(toOffset: 2 * gptSectorSize)
        try outHandle.write(contentsOf: gptEntries)

        // Write clean 4096-byte vbmeta at vbmetaPartitionOffset
        try outHandle.seek(toOffset: layout.vbmetaPartitionOffset)
        try outHandle.write(contentsOf: vbmeta4096)

        // Write Primary & Backup LpMetadataGeometry + Metadata Slots 0 & 1
        try outHandle.seek(toOffset: layout.superPartitionOffset + 0x1000)
        try outHandle.write(contentsOf: geometryPadded)
        try outHandle.seek(toOffset: layout.superPartitionOffset + 0x2000)
        try outHandle.write(contentsOf: geometryPadded)

        let slotPayload = lpHeader + lpTables
        try outHandle.seek(toOffset: layout.superPartitionOffset + 0x3000)
        try outHandle.write(contentsOf: slotPayload)
        try outHandle.seek(toOffset: layout.superPartitionOffset + 0x3000 + UInt64(maxMetaSize))
        try outHandle.write(contentsOf: slotPayload)

        // Stream each modified logical partition directly into its super extent
        for (idx, part) in layout.partitions.enumerated() {
            try streamCopyFile(
                fromFileAt: part.fileURL,
                toHandle: outHandle,
                destinationOffset: partWriteOffsetsInDisk[idx]
            )
        }

        // Write Backup GPT entries & header at end of disk
        try outHandle.seek(toOffset: backupEntriesLBA * gptSectorSize)
        try outHandle.write(contentsOf: gptEntries)
        try outHandle.seek(toOffset: backupHeaderLBA * gptSectorSize)
        try outHandle.write(contentsOf: backupGPT)

        return BakedSuperImageResult(
            outputSystemImageURL: outputSystemImageURL,
            vbmetaSize: vbmeta4096.count,
            vbmetaSHA256Hex: vbmetaDigestHex
        )
    }

    /// Creates a sparse raw disk image with a valid protective MBR and 4K-native (or 512B) GPT containing
    /// a single named Linux filesystem partition (e.g. `"userdata"` or `"metadata"`) starting at 1 MiB.
    /// Guarantees stable `/dev/block/platform/.../by-name/<partitionName>` resolution across async SCSI/UFS probes.
    @discardableResult
    public func createSinglePartitionGPTDisk(
        at outputURL: URL,
        sizeBytes: UInt64,
        partitionName: String,
        gptSectorSize: UInt64 = 4096
    ) throws -> SinglePartitionGPTLayout {
        precondition(gptSectorSize == 512 || gptSectorSize == 4096, "Unsupported GPT logical sector size")
        let alignedSize = max(4 * Self.oneMiB, ((sizeBytes + Self.oneMiB - 1) / Self.oneMiB) * Self.oneMiB)
        let totalLBAs = alignedSize / gptSectorSize
        let numEntries: UInt32 = 128
        let entrySize: UInt32 = 128
        let entriesBytesCount = Int(numEntries * entrySize) // 16384 bytes
        let entriesSectorCount = UInt64(entriesBytesCount) / gptSectorSize
        let firstUsableLBA: UInt64 = 2 + entriesSectorCount
        let backupEntriesLBA = totalLBAs - entriesSectorCount - 1
        let backupHeaderLBA = totalLBAs - 1
        let lastUsableLBA = backupEntriesLBA - 1

        let partFirstLBA = Self.oneMiB / gptSectorSize
        let partLastLBA = lastUsableLBA

        // Protective MBR (LBA 0)
        var mbr = Data(repeating: 0, count: 512)
        mbr[446 + 1] = 0x00; mbr[446 + 2] = 0x02; mbr[446 + 3] = 0x00
        mbr[446 + 4] = 0xEE // EFI GPT protective partition
        mbr[446 + 5] = 0xFF; mbr[446 + 6] = 0xFF; mbr[446 + 7] = 0xFF
        writeUInt32LE(1, into: &mbr, at: 446 + 8)
        writeUInt32LE(UInt32(min(totalLBAs - 1, UInt64(UInt32.max))), into: &mbr, at: 446 + 12)
        mbr[510] = 0x55
        mbr[511] = 0xAA

        // Partition entries (1 Linux filesystem partition: 0FC63DAF-8483-4772-8E79-3D69D8477DE4)
        var gptEntries = Data(repeating: 0, count: entriesBytesCount)
        let linuxFsTypeGUID: [UInt8] = [
            0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
            0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4
        ]
        gptEntries.replaceSubrange(0..<16, with: linuxFsTypeGUID)
        let partGUIDDigest = Array(SHA256.hash(data: Data("maddroid-gpt-part-\(partitionName)".utf8)))
        gptEntries.replaceSubrange(16..<32, with: partGUIDDigest.prefix(16))
        writeUInt64LE(partFirstLBA, into: &gptEntries, at: 32)
        writeUInt64LE(partLastLBA, into: &gptEntries, at: 40)
        writeUInt64LE(0, into: &gptEntries, at: 48)
        let utf16Name = Array(partitionName.utf16.prefix(35))
        for (i, unit) in utf16Name.enumerated() {
            gptEntries[56 + i * 2] = UInt8(unit & 0xFF)
            gptEntries[56 + i * 2 + 1] = UInt8((unit >> 8) & 0xFF)
        }

        let entriesCRC = crc32IEEE(gptEntries)
        var primaryGPT = Data(repeating: 0, count: 92)
        primaryGPT.replaceSubrange(0..<8, with: Data("EFI PART".utf8))
        writeUInt32LE(0x0001_0000, into: &primaryGPT, at: 8)
        writeUInt32LE(92, into: &primaryGPT, at: 12)
        writeUInt64LE(1, into: &primaryGPT, at: 24)
        writeUInt64LE(backupHeaderLBA, into: &primaryGPT, at: 32)
        writeUInt64LE(firstUsableLBA, into: &primaryGPT, at: 40)
        writeUInt64LE(lastUsableLBA, into: &primaryGPT, at: 48)
        let diskGUIDDigest = Array(SHA256.hash(data: Data("maddroid-gpt-disk-\(partitionName)".utf8)))
        primaryGPT.replaceSubrange(56..<72, with: diskGUIDDigest.prefix(16))
        writeUInt64LE(2, into: &primaryGPT, at: 72)
        writeUInt32LE(numEntries, into: &primaryGPT, at: 80)
        writeUInt32LE(entrySize, into: &primaryGPT, at: 84)
        writeUInt32LE(entriesCRC, into: &primaryGPT, at: 88)
        writeUInt32LE(0, into: &primaryGPT, at: 16)
        writeUInt32LE(crc32IEEE(primaryGPT), into: &primaryGPT, at: 16)

        var backupGPT = primaryGPT
        writeUInt64LE(backupHeaderLBA, into: &backupGPT, at: 24)
        writeUInt64LE(1, into: &backupGPT, at: 32)
        writeUInt64LE(backupEntriesLBA, into: &backupGPT, at: 72)
        writeUInt32LE(0, into: &backupGPT, at: 16)
        writeUInt32LE(crc32IEEE(backupGPT), into: &backupGPT, at: 16)

        let fm = FileManager.default
        try fm.createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        if fm.fileExists(atPath: outputURL.path) {
            try fm.removeItem(at: outputURL)
        }
        fm.createFile(atPath: outputURL.path, contents: nil)
        let handle = try FileHandle(forWritingTo: outputURL)
        defer { try? handle.close() }
        try handle.truncate(atOffset: alignedSize)
        try handle.seek(toOffset: 0)
        try handle.write(contentsOf: mbr)
        try handle.seek(toOffset: gptSectorSize)
        try handle.write(contentsOf: primaryGPT)
        try handle.seek(toOffset: 2 * gptSectorSize)
        try handle.write(contentsOf: gptEntries)
        try handle.seek(toOffset: backupEntriesLBA * gptSectorSize)
        try handle.write(contentsOf: gptEntries)
        try handle.seek(toOffset: backupHeaderLBA * gptSectorSize)
        try handle.write(contentsOf: backupGPT)

        return SinglePartitionGPTLayout(
            totalDiskBytes: alignedSize,
            partitionByteOffset: partFirstLBA * gptSectorSize,
            partitionByteSize: (partLastLBA - partFirstLBA + 1) * gptSectorSize,
            sectorSize: gptSectorSize
        )
    }

    public func buildVerifiedBootParamsTextproto(vbmetaSize: Int, vbmetaSHA256Hex: String) -> String {
        """
        # androidboot.vbmeta.size=\(vbmetaSize) androidboot.vbmeta.hash_alg=sha256 androidboot.vbmeta.digest=\(vbmetaSHA256Hex)
        major_version: 2
        param: "androidboot.vbmeta.size=\(vbmetaSize)"
        param: "androidboot.vbmeta.hash_alg=sha256"
        param: "androidboot.vbmeta.digest=\(vbmetaSHA256Hex)"
        """
    }

    private func buildDisabledVerificationVbmetaHeader() -> Data {
        let auxBlockSize: UInt64 = 3840 // 60 * 64-byte aligned -> total 256 + 3840 = 4096 bytes
        var hdr = Data(repeating: 0, count: 256 + Int(auxBlockSize))
        hdr.replaceSubrange(0..<4, with: Data("AVB0".utf8))
        writeUInt32BE(1, into: &hdr, at: 4)               // required_libavb_version_major = 1
        writeUInt32BE(0, into: &hdr, at: 8)               // required_libavb_version_minor = 0
        writeUInt64BE(0, into: &hdr, at: 12)              // authentication_data_block_size = 0
        writeUInt64BE(auxBlockSize, into: &hdr, at: 20)   // auxiliary_data_block_size = 3840
        writeUInt32BE(0, into: &hdr, at: 28)              // algorithm_type = AVB_ALGORITHM_TYPE_NONE
        writeUInt32BE(3, into: &hdr, at: 120)             // flags = HASHTREE_DISABLED (1) | VERIFICATION_DISABLED (2)
        let release = Data("avbtool 1.2.0".utf8)
        hdr.replaceSubrange(128..<(128 + release.count), with: release)
        return hdr
    }

    private func streamCopy(
        from source: FileHandle,
        sourceOffset: UInt64,
        byteCount: UInt64,
        toFileAt destURL: URL
    ) throws {
        FileManager.default.createFile(atPath: destURL.path, contents: nil)
        let dst = try FileHandle(forWritingTo: destURL)
        defer { try? dst.close() }
        try source.seek(toOffset: sourceOffset)
        var remaining = byteCount
        while remaining > 0 {
            let toRead = Int(min(UInt64(Self.chunkBytes), remaining))
            guard let chunk = try source.read(upToCount: toRead), !chunk.isEmpty else {
                throw MadDroidError.ioFailure(
                    path: destURL.path,
                    operation: "extract_partition_chunk",
                    reason: "Unexpected EOF while streaming super partition"
                )
            }
            try dst.write(contentsOf: chunk)
            remaining -= UInt64(chunk.count)
        }
    }

    private func streamCopyFile(
        fromFileAt sourceURL: URL,
        toHandle destHandle: FileHandle,
        destinationOffset: UInt64
    ) throws {
        let src = try FileHandle(forReadingFrom: sourceURL)
        defer { try? src.close() }
        try destHandle.seek(toOffset: destinationOffset)
        while true {
            guard let chunk = try src.read(upToCount: Self.chunkBytes), !chunk.isEmpty else {
                break
            }
            try destHandle.write(contentsOf: chunk)
        }
    }

    private func decodeUTF16LEName(_ data: Data) -> String {
        var units: [UInt16] = []
        var idx = 0
        while idx + 1 < data.count {
            let u = UInt16(data[data.startIndex + idx]) | (UInt16(data[data.startIndex + idx + 1]) << 8)
            if u == 0 { break }
            units.append(u)
            idx += 2
        }
        return String(decoding: units, as: UTF16.self)
    }

    private func decodeASCIIZ(_ data: Data) -> String {
        var bytes: [UInt8] = []
        for b in data {
            if b == 0 { break }
            bytes.append(b)
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        let i = data.startIndex + offset
        return UInt16(data[i]) | (UInt16(data[i + 1]) << 8)
    }

    private func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        let i = data.startIndex + offset
        return UInt32(data[i])
            | (UInt32(data[i + 1]) << 8)
            | (UInt32(data[i + 2]) << 16)
            | (UInt32(data[i + 3]) << 24)
    }

    private func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        let lo = UInt64(readUInt32LE(data, at: offset))
        let hi = UInt64(readUInt32LE(data, at: offset + 4))
        return lo | (hi << 32)
    }

    private func readUInt64BE(_ data: Data, at offset: Int) -> UInt64 {
        let i = data.startIndex + offset
        var val: UInt64 = 0
        for k in 0..<8 {
            val = (val << 8) | UInt64(data[i + k])
        }
        return val
    }

    private func writeUInt32LE(_ value: UInt32, into data: inout Data, at offset: Int) {
        let i = data.startIndex + offset
        data[i] = UInt8(value & 0xFF)
        data[i + 1] = UInt8((value >> 8) & 0xFF)
        data[i + 2] = UInt8((value >> 16) & 0xFF)
        data[i + 3] = UInt8((value >> 24) & 0xFF)
    }

    private func writeUInt64LE(_ value: UInt64, into data: inout Data, at offset: Int) {
        writeUInt32LE(UInt32(value & 0xFFFF_FFFF), into: &data, at: offset)
        writeUInt32LE(UInt32((value >> 32) & 0xFFFF_FFFF), into: &data, at: offset + 4)
    }

    private func writeUInt32BE(_ value: UInt32, into data: inout Data, at offset: Int) {
        let i = data.startIndex + offset
        data[i] = UInt8((value >> 24) & 0xFF)
        data[i + 1] = UInt8((value >> 16) & 0xFF)
        data[i + 2] = UInt8((value >> 8) & 0xFF)
        data[i + 3] = UInt8(value & 0xFF)
    }

    private func writeUInt64BE(_ value: UInt64, into data: inout Data, at offset: Int) {
        writeUInt32BE(UInt32((value >> 32) & 0xFFFF_FFFF), into: &data, at: offset)
        writeUInt32BE(UInt32(value & 0xFFFF_FFFF), into: &data, at: offset + 4)
    }

    private func crc32IEEE(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >>= 1
                }
            }
        }
        return crc ^ 0xFFFF_FFFF
    }
}
