import Foundation
import MadDroidDomain

public struct ModemSimulatorConfigurator: Sendable {
    public init() {}

    public func stageModemTemplateDirectory(
        targetRootDirectory: URL,
        systemImageDirectory: URL,
        identity: DeviceIdentity
    ) throws {
        let targetModemDir = targetRootDirectory
            .appendingPathComponent("data/misc/modem_simulator", isDirectory: true)
        try writeModemSimulatorFiles(
            into: targetModemDir,
            systemImageDirectory: systemImageDirectory,
            identity: identity,
            includeNvram: false
        )
    }

    public func configureModemSimulator(
        avdInnerDirectory: URL,
        systemImageDirectory: URL,
        identity: DeviceIdentity
    ) throws {
        let targetModemDir = avdInnerDirectory.appendingPathComponent("modem_simulator", isDirectory: true)
        try writeModemSimulatorFiles(
            into: targetModemDir,
            systemImageDirectory: systemImageDirectory,
            identity: identity,
            includeNvram: true
        )
    }

    private func writeModemSimulatorFiles(
        into targetModemDir: URL,
        systemImageDirectory: URL,
        identity: DeviceIdentity,
        includeNvram: Bool
    ) throws {
        let fm = FileManager.default
        let sourceModemDir = systemImageDirectory
            .appendingPathComponent("data/misc/modem_simulator", isDirectory: true)
        let sourceSim0URL = sourceModemDir.appendingPathComponent("iccprofile_for_sim0.xml")
        guard fm.fileExists(atPath: sourceSim0URL.path) else {
            throw MadDroidError.missingRequiredFile(
                fileName: "iccprofile_for_sim0.xml",
                expectedPath: sourceSim0URL.path
            )
        }

        let targetFilesDir = targetModemDir
            .appendingPathComponent("etc/modem_simulator/files", isDirectory: true)

        do {
            try fm.createDirectory(at: targetFilesDir, withIntermediateDirectories: true)
        } catch {
            throw MadDroidError.ioFailure(
                path: targetFilesDir.path,
                operation: "create_modem_simulator_dirs",
                reason: error.localizedDescription
            )
        }

        // 1. Copy carrier API test profile if present in SDK system image
        let carrierTestsSource = sourceModemDir.appendingPathComponent("iccprofile_for_carrierapitests.xml")
        let carrierTestsTarget = targetModemDir.appendingPathComponent("iccprofile_for_carrierapitests.xml")
        if fm.fileExists(atPath: carrierTestsSource.path) {
            if fm.fileExists(atPath: carrierTestsTarget.path) {
                try fm.removeItem(at: carrierTestsTarget)
            }
            try fm.copyItem(at: carrierTestsSource, to: carrierTestsTarget)
        }

        // 2. Customize iccprofile_for_sim0.xml with per-VM ICCID (both <CCID> and BCD EF_ICCID) + IMSI (<CIMI>)
        let rawSim0XML: String
        do {
            rawSim0XML = try String(contentsOf: sourceSim0URL, encoding: .utf8)
        } catch {
            throw MadDroidError.ioFailure(
                path: sourceSim0URL.path,
                operation: "read_iccprofile_sim0",
                reason: error.localizedDescription
            )
        }
        let customizedSim0XML = customizeICCSimProfile(
            xml: rawSim0XML,
            iccid: identity.iccid,
            imsi: identity.imsi,
            mnc: identity.mnc,
            countryISO: identity.countryISO
        )
        let targetSim0URL = targetModemDir.appendingPathComponent("iccprofile_for_sim0.xml")
        try writeUTF8(customizedSim0XML, to: targetSim0URL)

        // 3. Write etc/modem_simulator/files/numeric_operator.xml mapping both target MCC+MNC
        //    and default emulator RPLMN (311740 / 310260) to the real carrier name.
        let numericCode = identity.mcc + identity.mnc
        let operatorUpper = identity.operatorName.uppercased()
        var operatorLines: [String] = [
            "        <item numeric=\"\(numericCode)\">\(identity.operatorName)=\(operatorUpper)</item>"
        ]
        for fallbackPLMN in ["311740", "310260"] where fallbackPLMN != numericCode {
            operatorLines.append(
                "        <item numeric=\"\(fallbackPLMN)\">\(identity.operatorName)=\(operatorUpper)</item>"
            )
        }
        let numericOperatorXML = """
        <?xml version="1.0" encoding="utf-8"?>
        <resources xmlns:xliff="urn:oasis:names:tc:xliff:document:1.2">
            <add-resource name="numeric_to_operator" type="array"/>
            <string-array name="numeric_to_operator">
        \(operatorLines.joined(separator: "\n"))
            </string-array>
        </resources>
        """
        let targetOperatorURL = targetFilesDir.appendingPathComponent("numeric_operator.xml")
        try writeUTF8(numericOperatorXML + "\n", to: targetOperatorURL)

        // 4. Write modem_nvram.json configured for 4G/5G operator numeric when populating AVD directly
        if includeNvram {
            let nvramJSON = """
            {
                "instances" : {
                    "0" : {
                        "emergency_mode" : false,
                        "modem_technoloy" : 2,
                        "network_selection_mode" : 0,
                        "operator_numeric" : "\(numericCode)",
                        "preferred_network_mode" : 513
                    }
                }
            }
            """
            let targetNvramURL = targetModemDir.appendingPathComponent("modem_nvram.json")
            try writeUTF8(nvramJSON + "\n", to: targetNvramURL)
        }
    }

    private func customizeICCSimProfile(
        xml: String,
        iccid: String,
        imsi: String,
        mnc: String,
        countryISO: String
    ) -> String {
        var result = xml
        result = replacingTagValue(in: result, tag: "CCID", newValue: iccid)
        result = replacingTagValue(in: result, tag: "CIMI", newValue: imsi)
        let bcdICCID = nibbleSwappedBCD(iccid)
        result = result.replacingOccurrences(
            of: "144,0,98683081462002318379",
            with: "144,0,\(bcdICCID)"
        )
        let mncLengthByte = String(format: "%02X", max(2, min(3, mnc.count)))
        result = result.replacingOccurrences(
            of: "144,0,00000003",
            with: "144,0,000000\(mncLengthByte)"
        )
        let msisdnBCD = buildMSISDNRecordBCD(countryISO: countryISO, imsi: imsi)
        result = result.replacingOccurrences(
            of: "144,0,000000000000000000000000000007915155214365F7FFFFFFFFFFFF",
            with: "144,0,00000000000000000000000000000791\(msisdnBCD)FFFFFFFFFFFF"
        )
        return result
    }

    private func buildMSISDNRecordBCD(countryISO: String, imsi: String) -> String {
        let suffix7 = String(imsi.filter(\.isNumber).suffix(7))
        let paddedSuffix = suffix7.count == 7 ? suffix7 : "8123456"
        let fullDigits: String
        switch countryISO.lowercased() {
        case "vn":
            fullDigits = "8498" + paddedSuffix
        case "jp":
            fullDigits = "8190" + paddedSuffix
        case "cn":
            fullDigits = "8613" + paddedSuffix
        case "kr":
            fullDigits = "8210" + paddedSuffix
        default:
            fullDigits = "1415" + paddedSuffix
        }
        return nibbleSwappedBCD(fullDigits)
    }

    private func replacingTagValue(in xml: String, tag: String, newValue: String) -> String {
        let openTag = "<\(tag)>"
        let closeTag = "</\(tag)>"
        guard let openRange = xml.range(of: openTag),
              let closeRange = xml.range(of: closeTag, range: openRange.upperBound..<xml.endIndex) else {
            return xml
        }
        var copy = xml
        copy.replaceSubrange(openRange.upperBound..<closeRange.lowerBound, with: newValue)
        return copy
    }

    private func nibbleSwappedBCD(_ digits: String) -> String {
        let padded = digits.count % 2 == 0 ? digits : digits + "F"
        let chars = Array(padded)
        var out = ""
        out.reserveCapacity(chars.count)
        var idx = 0
        while idx + 1 < chars.count {
            out.append(chars[idx + 1])
            out.append(chars[idx])
            idx += 2
        }
        return out
    }

    private func writeUTF8(_ text: String, to url: URL) throws {
        do {
            try Data(text.utf8).write(to: url, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(
                path: url.path,
                operation: "write_modem_simulator_file",
                reason: error.localizedDescription
            )
        }
    }
}
