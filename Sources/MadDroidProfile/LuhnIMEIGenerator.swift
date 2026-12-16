import Foundation
import MadDroidDomain

public struct LuhnIMEIGenerator: Sendable {
    public init() {}

    public func generate(tacPrefix: String) throws -> String {
        guard tacPrefix.count == 8, tacPrefix.allSatisfy(\.isNumber) else {
            throw MadDroidError.invalidTACPrefix(prefix: tacPrefix)
        }

        var serialDigits = ""
        serialDigits.reserveCapacity(6)
        for _ in 0..<6 {
            let digit = Int.random(in: 0...9)
            serialDigits.append(String(digit))
        }

        let base14 = tacPrefix + serialDigits
        let checkDigit = try computeCheckDigit(forFirst14Digits: base14)
        return base14 + String(checkDigit)
    }

    public func computeCheckDigit(forFirst14Digits base14: String) throws -> Int {
        guard base14.count == 14, base14.allSatisfy(\.isNumber) else {
            throw MadDroidError.invalidTACPrefix(prefix: base14)
        }

        var sum = 0
        for (index, character) in base14.enumerated() {
            guard let digit = character.wholeNumberValue else {
                throw MadDroidError.invalidTACPrefix(prefix: base14)
            }
            if index % 2 == 1 {
                let doubled = digit * 2
                sum += doubled > 9 ? (doubled - 9) : doubled
            } else {
                sum += digit
            }
        }
        return (10 - (sum % 10)) % 10
    }

    public func isValidIMEI(_ imei: String) -> Bool {
        guard imei.count == 15, imei.allSatisfy(\.isNumber) else {
            return false
        }
        let base14 = String(imei.prefix(14))
        guard let expectedLast = try? computeCheckDigit(forFirst14Digits: base14),
              let actualLast = imei.last?.wholeNumberValue else {
            return false
        }
        return expectedLast == actualLast
    }
}
