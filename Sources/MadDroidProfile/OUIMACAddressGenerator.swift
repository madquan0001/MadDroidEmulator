import Foundation
import MadDroidDomain

public struct OUIMACAddressGenerator: Sendable {
    public init() {}

    public func generate(ouiPrefix: String) throws -> String {
        let octets = ouiPrefix.split(separator: ":")
        guard octets.count == 3,
              octets.allSatisfy({ $0.count == 2 && $0.allSatisfy(\.isHexDigit) }) else {
            throw MadDroidError.invalidOUIPrefix(prefix: ouiPrefix)
        }

        let b3 = UInt8.random(in: 0x00...0xFF)
        let b4 = UInt8.random(in: 0x00...0xFF)
        let b5 = UInt8.random(in: 0x00...0xFF)

        let suffix = String(format: "%02X:%02X:%02X", b3, b4, b5)
        return "\(ouiPrefix.uppercased()):\(suffix)"
    }
}
