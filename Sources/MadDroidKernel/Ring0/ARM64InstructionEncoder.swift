import Foundation
import MadDroidDomain

public enum ARM64InstructionEncoder {
    public static let btiC: UInt32 = 0xD503_245F
    public static let scsPushLR: UInt32 = 0xF800_865E
    public static let scsPopLR: UInt32 = 0xF85F_8E5E
    public static let paciasp: UInt32 = 0xD503_233F
    public static let autiasp: UInt32 = 0xD503_23BF
    public static let ret: UInt32 = 0xD65F_03C0
    public static let nop: UInt32 = 0xD503_201F

    public static func readUInt32LE(from data: Data, at offset: Int) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else {
            throw MadDroidError.invalidConfiguration(
                field: "arm64.readUInt32LE",
                reason: "Offset \(offset) out of bounds for image of \(data.count) bytes"
            )
        }
        return data.withUnsafeBytes { raw in
            let ptr = raw.baseAddress!.advanced(by: offset)
            var value: UInt32 = 0
            memcpy(&value, ptr, 4)
            return UInt32(littleEndian: value)
        }
    }

    public static func writeUInt32LE(_ value: UInt32, into data: inout Data, at offset: Int) throws {
        guard offset >= 0, offset + 4 <= data.count else {
            throw MadDroidError.invalidConfiguration(
                field: "arm64.writeUInt32LE",
                reason: "Offset \(offset) out of bounds for image of \(data.count) bytes"
            )
        }
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { bytes in
            data.replaceSubrange(offset..<(offset + 4), with: bytes)
        }
    }

    public static func encodeUnconditionalBranch(from sourceOffset: Int, to targetOffset: Int) throws -> UInt32 {
        let delta = Int64(targetOffset) - Int64(sourceOffset)
        guard (delta & 3) == 0 else {
            throw MadDroidError.invalidConfiguration(
                field: "arm64.branch",
                reason: "Unaligned branch delta \(delta) from 0x\(String(sourceOffset, radix: 16)) to 0x\(String(targetOffset, radix: 16))"
            )
        }
        let imm26Signed = delta >> 2
        let minImm: Int64 = -(1 << 25)
        let maxImm: Int64 = (1 << 25) - 1
        guard imm26Signed >= minImm && imm26Signed <= maxImm else {
            throw MadDroidError.invalidConfiguration(
                field: "arm64.branch",
                reason: "Branch target 0x\(String(targetOffset, radix: 16)) out of ±128MiB range from 0x\(String(sourceOffset, radix: 16))"
            )
        }
        let imm26 = UInt32(bitPattern: Int32(imm26Signed)) & 0x03FF_FFFF
        return 0x1400_0000 | imm26
    }

    public static func encodeADRP(register rd: UInt32, from pcOffset: Int, to targetOffset: Int) throws -> UInt32 {
        guard rd <= 30 else {
            throw MadDroidError.invalidConfiguration(field: "arm64.adrp", reason: "Invalid destination register x\(rd)")
        }
        let pcPage = Int64(pcOffset & ~0xFFF)
        let targetPage = Int64(targetOffset & ~0xFFF)
        let pageDelta = (targetPage - pcPage) >> 12
        let minDelta: Int64 = -(1 << 20)
        let maxDelta: Int64 = (1 << 20) - 1
        guard pageDelta >= minDelta && pageDelta <= maxDelta else {
            throw MadDroidError.invalidConfiguration(
                field: "arm64.adrp",
                reason: "ADRP target 0x\(String(targetOffset, radix: 16)) out of ±4GiB range from 0x\(String(pcOffset, radix: 16))"
            )
        }
        let imm21 = UInt32(bitPattern: Int32(pageDelta)) & 0x001F_FFFF
        let immLo = imm21 & 0x3
        let immHi = (imm21 >> 2) & 0x0007_FFFF
        return 0x9000_0000 | (immLo << 29) | (immHi << 5) | (rd & 0x1F)
    }

    public static func encodeAddImmediate12(dest rd: UInt32, source rn: UInt32, imm12: UInt32) -> UInt32 {
        0x9100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)
    }

    public static func encodeMovWImmediate(dest rd: UInt32, imm16: UInt16) -> UInt32 {
        0x5280_0000 | (UInt32(imm16) << 5) | (rd & 0x1F)
    }

    public static func isADRP(_ instruction: UInt32) -> Bool {
        (instruction & 0x9F00_0000) == 0x9000_0000
    }

    public static func decodeUnsignedLdrW32Offset(instruction: UInt32, baseRegister: UInt32) -> UInt32? {
        guard (instruction & 0xFFC0_0000) == 0xB940_0000 else {
            return nil
        }
        let rn = (instruction >> 5) & 0x1F
        guard rn == baseRegister else {
            return nil
        }
        let imm12 = (instruction >> 10) & 0xFFF
        return imm12 * 4
    }

    public static func decodeUnsignedLdrX64Offset(instruction: UInt32, baseRegister: UInt32) -> UInt32? {
        guard (instruction & 0xFFC0_0000) == 0xF940_0000 else {
            return nil
        }
        let rn = (instruction >> 5) & 0x1F
        guard rn == baseRegister else {
            return nil
        }
        let imm12 = (instruction >> 10) & 0xFFF
        return imm12 * 8
    }
}
