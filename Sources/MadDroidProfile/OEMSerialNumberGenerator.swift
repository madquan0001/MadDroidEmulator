import Foundation
import MadDroidDomain

public struct OEMSerialNumberGenerator: Sendable {
    private static let alphanumericUpper: [Character] = Array("0123456789ABCDEFGHJKLMNPQRSTUVWXYZ")
    private static let hexLower: [Character] = Array("0123456789abcdef")

    public init() {}

    public func generate(
        manufacturer: DeviceManufacturer,
        prefix: String,
        totalLength: Int
    ) throws -> String {
        guard totalLength > prefix.count, !prefix.isEmpty else {
            throw MadDroidError.invalidSerialPattern(pattern: "\(prefix)[\(totalLength)]")
        }

        let alphabet: [Character] = switch manufacturer {
        case .xiaomi:
            Self.hexLower
        case .samsung, .sony, .google, .onePlus, .oppo, .huawei:
            Self.alphanumericUpper
        }

        var result = prefix
        let remaining = totalLength - prefix.count
        for _ in 0..<remaining {
            let idx = Int.random(in: 0..<alphabet.count)
            result.append(alphabet[idx])
        }
        return result
    }
}
