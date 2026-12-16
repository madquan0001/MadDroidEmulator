import CryptoKit
import Foundation
import MadDroidDomain

public struct FileDigestCalculator: Sendable {
    public init() {}

    public func sha256Hex(ofFileAt url: URL) throws -> String {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw MadDroidError.ioFailure(
                path: url.path,
                operation: "read_for_sha256",
                reason: error.localizedDescription
            )
        }
        return sha256Hex(of: data)
    }

    public func sha256Hex(of data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
