import Foundation
import MadDroidDomain

public struct DeviceIdentityFactory: Sendable {
    private let imeiGenerator: LuhnIMEIGenerator
    private let macGenerator: OUIMACAddressGenerator
    private let serialGenerator: OEMSerialNumberGenerator

    public init(
        imeiGenerator: LuhnIMEIGenerator = LuhnIMEIGenerator(),
        macGenerator: OUIMACAddressGenerator = OUIMACAddressGenerator(),
        serialGenerator: OEMSerialNumberGenerator = OEMSerialNumberGenerator()
    ) {
        self.imeiGenerator = imeiGenerator
        self.macGenerator = macGenerator
        self.serialGenerator = serialGenerator
    }

    public func generateIdentity(for profile: DeviceProfile) throws -> DeviceIdentity {
        guard let tac = profile.telephony.tacPrefixes.randomElement() else {
            throw MadDroidError.invalidTACPrefix(prefix: "")
        }
        guard let wifiOUI = profile.telephony.wifiOUIPrefixes.randomElement() else {
            throw MadDroidError.invalidOUIPrefix(prefix: "")
        }
        guard let btOUI = profile.telephony.bluetoothOUIPrefixes.randomElement() else {
            throw MadDroidError.invalidOUIPrefix(prefix: "")
        }

        let imei = try imeiGenerator.generate(tacPrefix: tac)
        let wifiMAC = try macGenerator.generate(ouiPrefix: wifiOUI)
        let btMAC = try macGenerator.generate(ouiPrefix: btOUI)
        let serial = try serialGenerator.generate(
            manufacturer: profile.manufacturer,
            prefix: profile.telephony.serialPrefix,
            totalLength: profile.telephony.serialLength
        )

        let msin = randomDigits(count: 10)
        let imsi = profile.telephony.defaultMCC + profile.telephony.defaultMNC + msin
        let iccidBase = "8984\(profile.telephony.defaultMNC)\(randomDigits(count: 13))"
        let iccid = iccidBase + String(computeLuhnCheckDigit(for: iccidBase))
        let androidID = randomHexLower(byteCount: 8)
        let gsfID = String(UInt64.random(in: 1_000_000_000_000_000...9_000_000_000_000_000))
        let drmID = randomHexLower(byteCount: 32)
        let phoneNumber = "+849\(randomDigits(count: 8))"

        return DeviceIdentity(
            profileID: profile.id,
            imei: imei,
            serialNumber: serial,
            wifiMACAddress: wifiMAC,
            bluetoothMACAddress: btMAC,
            imsi: imsi,
            iccid: iccid,
            androidID: androidID,
            gsfID: gsfID,
            advertisingID: UUID(),
            drmDeviceUniqueIDHex: drmID,
            phoneNumber: phoneNumber,
            operatorName: profile.telephony.defaultOperatorName,
            countryISO: profile.telephony.defaultCountryISO,
            mcc: profile.telephony.defaultMCC,
            mnc: profile.telephony.defaultMNC,
            timezone: profile.telephony.defaultTimezone,
            locale: profile.telephony.defaultLocale
        )
    }

    private func randomDigits(count: Int) -> String {
        var output = ""
        output.reserveCapacity(count)
        for _ in 0..<count {
            output.append(String(Int.random(in: 0...9)))
        }
        return output
    }

    private func randomHexLower(byteCount: Int) -> String {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(byteCount)
        for _ in 0..<byteCount {
            bytes.append(UInt8.random(in: 0...255))
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func computeLuhnCheckDigit(for numericString: String) -> Int {
        var sum = 0
        let digits = numericString.compactMap(\.wholeNumberValue)
        for (offset, digit) in digits.reversed().enumerated() {
            if offset % 2 == 0 {
                let doubled = digit * 2
                sum += doubled > 9 ? (doubled - 9) : doubled
            } else {
                sum += digit
            }
        }
        return (10 - (sum % 10)) % 10
    }
}
