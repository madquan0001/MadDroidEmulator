import Foundation
import MadDroidDomain

public struct CPIOEntry: Sendable, Equatable {
    public var path: String
    public var mode: UInt32
    public var uid: UInt32
    public var gid: UInt32
    public var nlink: UInt32
    public var mtime: UInt32
    public var devMajor: UInt32
    public var devMinor: UInt32
    public var rdevMajor: UInt32
    public var rdevMinor: UInt32
    public var payload: Data

    public init(
        path: String,
        mode: UInt32,
        uid: UInt32 = 0,
        gid: UInt32 = 0,
        nlink: UInt32 = 1,
        mtime: UInt32 = 0,
        devMajor: UInt32 = 0,
        devMinor: UInt32 = 0,
        rdevMajor: UInt32 = 0,
        rdevMinor: UInt32 = 0,
        payload: Data = Data()
    ) {
        self.path = path
        self.mode = mode
        self.uid = uid
        self.gid = gid
        self.nlink = nlink
        self.mtime = mtime
        self.devMajor = devMajor
        self.devMinor = devMinor
        self.rdevMajor = rdevMajor
        self.rdevMinor = rdevMinor
        self.payload = payload
    }

    public static func directory(path: String, permissions: UInt32) -> CPIOEntry {
        CPIOEntry(path: path, mode: 0o040000 | (permissions & 0o7777), nlink: 2)
    }

    public static func regularFile(path: String, permissions: UInt32, data: Data) -> CPIOEntry {
        CPIOEntry(path: path, mode: 0o100000 | (permissions & 0o7777), nlink: 1, payload: data)
    }
}

public struct CPIOArchiveInspection: Sendable, Equatable {
    public let trailerOffset: Int
    public let entryPaths: Set<String>

    public init(trailerOffset: Int, entryPaths: Set<String>) {
        self.trailerOffset = trailerOffset
        self.entryPaths = entryPaths
    }
}

public struct CPIOArchiveMerger: Sendable {
    private static let newcMagic = Data("070701".utf8)
    private static let lz4LegacyMagic = Data([0x02, 0x21, 0x4C, 0x18])
    private static let headerLength = 110
    private static let trailerName = "TRAILER!!!"

    public init() {}

    /// Splits a concatenated multi-frame LZ4 legacy ramdisk into individual LZ4 legacy frames.
    public func splitLZ4LegacyFrames(_ data: Data, sourcePath: String) throws -> [Data] {
        guard data.count >= 4, data.prefix(4) == Self.lz4LegacyMagic else {
            throw MadDroidError.invalidConfiguration(
                field: "ramdisk.lz4Header",
                reason: "Ramdisk '\(sourcePath)' does not start with LZ4 legacy magic 02 21 4C 18"
            )
        }
        var offsets: [Int] = [0]
        var cursor = 4
        while cursor + 4 <= data.count {
            guard let found = data.range(of: Self.lz4LegacyMagic, in: cursor..<data.count) else {
                break
            }
            // Verify the candidate frame header precedes a plausible block size
            if found.lowerBound + 8 <= data.count {
                offsets.append(found.lowerBound)
            }
            cursor = found.lowerBound + 4
        }
        var frames: [Data] = []
        frames.reserveCapacity(offsets.count)
        for index in offsets.indices {
            let start = offsets[index]
            let end = (index + 1 < offsets.count) ? offsets[index + 1] : data.count
            frames.append(Data(data[start..<end]))
        }
        return frames
    }

    public func inspect(archiveData: Data, sourcePath: String) throws -> CPIOArchiveInspection {
        let entries = try parseEntries(archiveData: archiveData, sourcePath: sourcePath)
        let paths = Set(entries.map(\.path))
        // Compute exact trailer offset
        var offset = 0
        while offset + Self.headerLength <= archiveData.count {
            let fileSize = try parseHexField(in: archiveData, offset: offset + 54, length: 8, sourcePath: sourcePath)
            let nameSize = try parseHexField(in: archiveData, offset: offset + 94, length: 8, sourcePath: sourcePath)
            let nameStart = offset + Self.headerLength
            let nameEnd = nameStart + nameSize
            let rawNameData = archiveData[nameStart..<nameEnd]
            let trimmed = rawNameData.last == 0 ? rawNameData.dropLast() : rawNameData
            if String(data: trimmed, encoding: .utf8) == Self.trailerName {
                return CPIOArchiveInspection(trailerOffset: offset, entryPaths: paths)
            }
            offset = alignUp4(alignUp4(nameEnd) + fileSize)
        }
        throw MadDroidError.invalidConfiguration(
            field: "ramdisk.cpioTrailer",
            reason: "Missing CPIO TRAILER!!! sentinel in '\(sourcePath)'"
        )
    }

    public func parseEntries(archiveData: Data, sourcePath: String) throws -> [CPIOEntry] {
        var offset = 0
        var entries: [CPIOEntry] = []

        while offset + Self.headerLength <= archiveData.count {
            let magicSlice = archiveData[offset..<(offset + 6)]
            guard magicSlice == Self.newcMagic else {
                throw MadDroidError.invalidConfiguration(
                    field: "ramdisk.cpioMagic",
                    reason: "Invalid SVR4 newc cpio magic at offset \(offset) in '\(sourcePath)'"
                )
            }

            let mode = UInt32(try parseHexField(in: archiveData, offset: offset + 14, length: 8, sourcePath: sourcePath))
            let uid = UInt32(try parseHexField(in: archiveData, offset: offset + 22, length: 8, sourcePath: sourcePath))
            let gid = UInt32(try parseHexField(in: archiveData, offset: offset + 30, length: 8, sourcePath: sourcePath))
            let nlink = UInt32(try parseHexField(in: archiveData, offset: offset + 38, length: 8, sourcePath: sourcePath))
            let mtime = UInt32(try parseHexField(in: archiveData, offset: offset + 46, length: 8, sourcePath: sourcePath))
            let fileSize = try parseHexField(in: archiveData, offset: offset + 54, length: 8, sourcePath: sourcePath)
            let devMajor = UInt32(try parseHexField(in: archiveData, offset: offset + 62, length: 8, sourcePath: sourcePath))
            let devMinor = UInt32(try parseHexField(in: archiveData, offset: offset + 70, length: 8, sourcePath: sourcePath))
            let rdevMajor = UInt32(try parseHexField(in: archiveData, offset: offset + 78, length: 8, sourcePath: sourcePath))
            let rdevMinor = UInt32(try parseHexField(in: archiveData, offset: offset + 86, length: 8, sourcePath: sourcePath))
            let nameSize = try parseHexField(in: archiveData, offset: offset + 94, length: 8, sourcePath: sourcePath)

            guard nameSize > 0 else {
                throw MadDroidError.invalidConfiguration(
                    field: "ramdisk.cpioNameSize",
                    reason: "Zero-length cpio entry name at offset \(offset) in '\(sourcePath)'"
                )
            }

            let nameStart = offset + Self.headerLength
            let nameEnd = nameStart + nameSize
            guard nameEnd <= archiveData.count else {
                throw MadDroidError.invalidConfiguration(
                    field: "ramdisk.cpioTruncated",
                    reason: "Truncated cpio entry name at offset \(offset) in '\(sourcePath)'"
                )
            }

            let rawNameData = archiveData[nameStart..<nameEnd]
            let trimmedNameData = rawNameData.last == 0 ? rawNameData.dropLast() : rawNameData
            guard let entryName = String(data: trimmedNameData, encoding: .utf8) else {
                throw MadDroidError.invalidConfiguration(
                    field: "ramdisk.cpioNameUTF8",
                    reason: "Non-UTF8 cpio entry name at offset \(offset) in '\(sourcePath)'"
                )
            }

            if entryName == Self.trailerName {
                return entries
            }

            let dataStart = alignUp4(nameEnd)
            let dataEnd = dataStart + fileSize
            guard dataEnd <= archiveData.count else {
                throw MadDroidError.invalidConfiguration(
                    field: "ramdisk.cpioTruncated",
                    reason: "Truncated cpio payload for '\(entryName)' at offset \(offset) in '\(sourcePath)'"
                )
            }

            entries.append(
                CPIOEntry(
                    path: normalizePath(entryName),
                    mode: mode,
                    uid: uid,
                    gid: gid,
                    nlink: nlink,
                    mtime: mtime,
                    devMajor: devMajor,
                    devMinor: devMinor,
                    rdevMajor: rdevMajor,
                    rdevMinor: rdevMinor,
                    payload: Data(archiveData[dataStart..<dataEnd])
                )
            )
            offset = alignUp4(dataEnd)
        }

        throw MadDroidError.invalidConfiguration(
            field: "ramdisk.cpioTrailer",
            reason: "Missing CPIO TRAILER!!! sentinel in '\(sourcePath)'"
        )
    }

    public func serializeEntries(_ entries: [CPIOEntry]) -> Data {
        var out = Data()
        var inode: UInt32 = 300000

        for entry in entries {
            inode &+= 1
            appendEntry(entry, inode: inode, into: &out)
        }

        let trailer = CPIOEntry(path: Self.trailerName, mode: 0, uid: 0, gid: 0, nlink: 1)
        appendEntry(trailer, inode: 0, into: &out)

        // Pad to 512-byte boundary (standard Linux initramfs convention)
        let rem = out.count % 512
        if rem != 0 {
            out.append(Data(repeating: 0, count: 512 - rem))
        }
        return out
    }

    public func merge(
        baseCPIO: Data,
        baseSourcePath: String,
        overlayCPIO: Data,
        overlaySourcePath: String
    ) throws -> Data {
        let baseInspection = try inspect(archiveData: baseCPIO, sourcePath: baseSourcePath)
        _ = try inspect(archiveData: overlayCPIO, sourcePath: overlaySourcePath)

        var merged = Data(capacity: baseInspection.trailerOffset + overlayCPIO.count)
        merged.append(baseCPIO[0..<baseInspection.trailerOffset])
        merged.append(overlayCPIO)
        return merged
    }

    private func appendEntry(_ entry: CPIOEntry, inode: UInt32, into out: inout Data) {
        let nameBytes = Data(entry.path.utf8) + Data([0])
        let header = String(
            format: "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
            inode,
            entry.mode,
            entry.uid,
            entry.gid,
            entry.nlink,
            entry.mtime,
            UInt32(entry.payload.count),
            entry.devMajor,
            entry.devMinor,
            entry.rdevMajor,
            entry.rdevMinor,
            UInt32(nameBytes.count),
            0 as UInt32
        )
        out.append(Data(header.utf8))
        out.append(nameBytes)
        let namePad = alignUp4(out.count) - out.count
        if namePad > 0 {
            out.append(Data(repeating: 0, count: namePad))
        }
        if !entry.payload.isEmpty {
            out.append(entry.payload)
            let dataPad = alignUp4(out.count) - out.count
            if dataPad > 0 {
                out.append(Data(repeating: 0, count: dataPad))
            }
        }
    }

    private func parseHexField(
        in data: Data,
        offset: Int,
        length: Int,
        sourcePath: String
    ) throws -> Int {
        let slice = data[offset..<(offset + length)]
        guard let hexString = String(data: slice, encoding: .ascii),
              let value = Int(hexString, radix: 16) else {
            throw MadDroidError.invalidConfiguration(
                field: "ramdisk.cpioHeaderHex",
                reason: "Invalid ASCII hex header field at offset \(offset) in '\(sourcePath)'"
            )
        }
        return value
    }

    private func alignUp4(_ value: Int) -> Int {
        (value + 3) & ~3
    }

    private func normalizePath(_ path: String) -> String {
        if path.hasPrefix("./") {
            return String(path.dropFirst(2))
        }
        return path
    }
}
