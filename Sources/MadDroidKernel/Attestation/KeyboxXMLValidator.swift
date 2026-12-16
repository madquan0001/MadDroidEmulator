import Foundation
import MadDroidDomain

public struct KeyboxXMLValidator: Sendable {
    private let digestCalculator: FileDigestCalculator

    public init(digestCalculator: FileDigestCalculator = FileDigestCalculator()) {
        self.digestCalculator = digestCalculator
    }

    public func validate(fileAt url: URL) throws -> KeyboxAttestationInfo {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw MadDroidError.missingRequiredFile(fileName: url.lastPathComponent, expectedPath: url.path)
        }

        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw MadDroidError.ioFailure(
                path: url.path,
                operation: "read_keybox_xml",
                reason: error.localizedDescription
            )
        }

        let delegate = KeyboxParserDelegate()
        let parser = XMLParser(data: data)
        parser.delegate = delegate

        guard parser.parse() else {
            let reason: String
            if let parserError = parser.parserError {
                reason = parserError.localizedDescription
            } else {
                reason = "Malformed XML structure"
            }
            throw MadDroidError.invalidKeyboxXML(path: url.path, reason: reason)
        }

        guard delegate.hasRootAndroidAttestation else {
            throw MadDroidError.invalidKeyboxXML(path: url.path, reason: "Missing <AndroidAttestation> root element")
        }
        guard let deviceID = delegate.deviceID, !deviceID.isEmpty else {
            throw MadDroidError.invalidKeyboxXML(path: url.path, reason: "Missing <Keybox DeviceID=\"...\"> attribute")
        }
        guard delegate.hasECDSAPrivateKey, delegate.ecdsaCertificateCount > 0 else {
            throw MadDroidError.invalidKeyboxXML(path: url.path, reason: "Keybox must include an ECDSA PrivateKey and non-empty CertificateChain")
        }
        guard delegate.hasRSAPrivateKey, delegate.rsaCertificateCount > 0 else {
            throw MadDroidError.invalidKeyboxXML(path: url.path, reason: "Keybox must include an RSA PrivateKey and non-empty CertificateChain")
        }

        return KeyboxAttestationInfo(
            deviceID: deviceID,
            ecdsaCertificateCount: delegate.ecdsaCertificateCount,
            rsaCertificateCount: delegate.rsaCertificateCount,
            sha256Digest: digestCalculator.sha256Hex(of: data)
        )
    }
}

private final class KeyboxParserDelegate: NSObject, XMLParserDelegate {
    var hasRootAndroidAttestation = false
    var deviceID: String?
    var hasECDSAPrivateKey = false
    var hasRSAPrivateKey = false
    var ecdsaCertificateCount = 0
    var rsaCertificateCount = 0

    private var activeAlgorithm: String?
    private var currentElementName: String = ""
    private var currentTextBuffer: String = ""

    func parser(
        _ parser: XMLParser,
        didStartElement elementName: String,
        namespaceURI: String?,
        qualifiedName qName: String?,
        attributes attributeDict: [String: String]
    ) {
        currentElementName = elementName
        currentTextBuffer = ""

        if elementName == "AndroidAttestation" {
            hasRootAndroidAttestation = true
        } else if elementName == "Keybox" {
            deviceID = attributeDict["DeviceID"]
        } else if elementName == "Key" {
            activeAlgorithm = attributeDict["algorithm"]?.lowercased()
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        currentTextBuffer.append(string)
    }

    func parser(
        _ parser: XMLParser,
        didEndElement elementName: String,
        namespaceURI: String?,
        qualifiedName qName: String?
    ) {
        let trimmed = currentTextBuffer.trimmingCharacters(in: .whitespacesAndNewlines)
        if elementName == "PrivateKey" && trimmed.contains("BEGIN") && trimmed.contains("PRIVATE KEY") {
            if activeAlgorithm == "ecdsa" { hasECDSAPrivateKey = true }
            if activeAlgorithm == "rsa" { hasRSAPrivateKey = true }
        } else if elementName == "Certificate" && trimmed.contains("BEGIN CERTIFICATE") {
            if activeAlgorithm == "ecdsa" { ecdsaCertificateCount += 1 }
            if activeAlgorithm == "rsa" { rsaCertificateCount += 1 }
        } else if elementName == "Key" {
            activeAlgorithm = nil
        }
        currentElementName = ""
        currentTextBuffer = ""
    }
}
