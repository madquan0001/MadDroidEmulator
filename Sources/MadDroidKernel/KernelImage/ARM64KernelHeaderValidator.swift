import Foundation
import MadDroidDomain

public struct ARM64KernelHeader: Sendable, Equatable {
    public let textOffset: UInt64
    public let imageSize: UInt64
    public let flags: UInt64
    public let magic: UInt32

    public init(textOffset: UInt64, imageSize: UInt64, flags: UInt64, magic: UInt32) {
        self.textOffset = textOffset
        self.imageSize = imageSize
        self.flags = flags
        self.magic = magic
    }
}

public struct ARM64KernelHeaderValidator: Sendable {
    public static let expectedARM64MagicLittleEndian: UInt32 = 0x644D5241
    private static let minimumHeaderSize = 64

    public init() {}

    public func validate(imageData: Data, sourcePath: String) throws -> ARM64KernelHeader {
        guard imageData.count >= Self.minimumHeaderSize else {
            throw MadDroidError.invalidARM64KernelHeader(
                path: sourcePath,
                observedMagicHex: "truncated(\(imageData.count)B)"
            )
        }

        let magic = readUInt32LE(imageData, offset: 0x38)
        guard magic == Self.expectedARM64MagicLittleEndian else {
            throw MadDroidError.invalidARM64KernelHeader(
                path: sourcePath,
                observedMagicHex: String(format: "0x%08X", magic)
            )
        }

        let textOffset = readUInt64LE(imageData, offset: 0x08)
        let imageSize = readUInt64LE(imageData, offset: 0x10)
        let flags = readUInt64LE(imageData, offset: 0x18)

        return ARM64KernelHeader(
            textOffset: textOffset,
            imageSize: imageSize,
            flags: flags,
            magic: magic
        )
    }

    private func readUInt32LE(_ data: Data, offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    private func readUInt64LE(_ data: Data, offset: Int) -> UInt64 {
        let low = UInt64(readUInt32LE(data, offset: offset))
        let high = UInt64(readUInt32LE(data, offset: offset + 4))
        return low | (high << 32)
    }
}
