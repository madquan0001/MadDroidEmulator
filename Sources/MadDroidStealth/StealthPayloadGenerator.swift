import Foundation
import MadDroidDomain

public struct StealthPayloadGenerator: Sendable {
    private let cpuInfoGenerator: CPUInfoGenerator
    private let propertyBuilder: PartitionPropertyBuilder
    private let featuresBuilder: SystemFeaturesXMLBuilder
    private let sensorSpoofBuilder: SensorSpoofConfigBuilder
    private let kernelIdentityBuilder: KernelIdentityTextBuilder

    public init(
        cpuInfoGenerator: CPUInfoGenerator = CPUInfoGenerator(),
        propertyBuilder: PartitionPropertyBuilder = PartitionPropertyBuilder(),
        featuresBuilder: SystemFeaturesXMLBuilder = SystemFeaturesXMLBuilder(),
        sensorSpoofBuilder: SensorSpoofConfigBuilder = SensorSpoofConfigBuilder(),
        kernelIdentityBuilder: KernelIdentityTextBuilder = KernelIdentityTextBuilder()
    ) {
        self.cpuInfoGenerator = cpuInfoGenerator
        self.propertyBuilder = propertyBuilder
        self.featuresBuilder = featuresBuilder
        self.sensorSpoofBuilder = sensorSpoofBuilder
        self.kernelIdentityBuilder = kernelIdentityBuilder
    }

    @discardableResult
    public func generatePayload(
        instance: VirtualMachineInstance,
        profile: DeviceProfile
    ) throws -> StealthPayloadFiles {
        let directory = instance.paths.stealthDirectory
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        } catch {
            throw MadDroidError.ioFailure(
                path: directory.path,
                operation: "create_stealth_dir",
                reason: error.localizedDescription
            )
        }

        let files = StealthPayloadFiles(stealthDirectory: directory)

        let properties = propertyBuilder.buildProperties(
            profile: profile,
            identity: instance.identity,
            stealthLevel: instance.config.stealthLevel
        )
        let propsContent = propertyBuilder.serializeAsEnvFile(properties)
        try writeUTF8(propsContent, to: files.propsFile)

        let cpuInfoContent = try cpuInfoGenerator.generate(soc: profile.soc, identity: instance.identity)
        try writeUTF8(cpuInfoContent, to: files.cpuInfoFile)

        let effectiveKernelRelease = KernelReleaseCompatibility.effectiveUTSRelease(
            profileRelease: profile.soc.kernelRelease,
            apiLevel: instance.config.apiLevel
        )
        let effectiveKernelVersion = kernelIdentityBuilder.buildKernelVersionLine(
            profile: profile,
            apiLevel: instance.config.apiLevel
        )
        try writeUTF8(effectiveKernelVersion + "\n", to: files.versionFile)

        let cleanCmdline = kernelIdentityBuilder.buildCleanKernelCmdline(
            profile: profile,
            identity: instance.identity
        )
        try writeUTF8(cleanCmdline + "\n", to: files.cmdlineFile)

        let gpuPayload = GPUSpoofPayload(
            glVendor: profile.gpu.glVendor,
            glRenderer: profile.gpu.glRenderer,
            glVersion: profile.gpu.glVersion,
            glShadingLanguageVersion: profile.gpu.glShadingLanguageVersion,
            eglVendor: profile.gpu.eglVendor,
            vulkanVendorID: profile.gpu.vulkanVendorID,
            vulkanDeviceID: profile.gpu.vulkanDeviceID,
            vulkanDriverVersion: profile.gpu.vulkanDriverVersion,
            vulkanAPIVersion: profile.gpu.vulkanAPIVersion,
            vulkanDeviceName: profile.gpu.vulkanDeviceName
        )
        try writeJSON(gpuPayload, to: files.gpuSpoofFile)

        let netTopology = VMNetworkTopology(
            instanceID: instance.id,
            countryISO: instance.identity.countryISO,
            backend: instance.config.backend,
            socVendor: profile.soc.vendor
        )

        let telephonyPayload = TelephonySpoofPayload(
            imei: instance.identity.imei,
            imsi: instance.identity.imsi,
            iccid: instance.identity.iccid,
            mcc: instance.identity.mcc,
            mnc: instance.identity.mnc,
            operatorNumeric: instance.identity.mcc + instance.identity.mnc,
            operatorName: instance.identity.operatorName,
            operatorShortName: instance.identity.operatorName,
            countryISO: instance.identity.countryISO,
            basebandVersion: profile.build.incremental,
            manufacturer: profile.build.manufacturer,
            model: profile.build.model,
            spnHex: buildEFSPNHex(operatorName: instance.identity.operatorName),
            cellInterfaceName: netTopology.cellInterfaceName,
            cellIpAddress: "\(netTopology.cellClientIp)/24",
            cellGateway: netTopology.cellGateway,
            cellDns: "\(netTopology.cellDnsPrimary) \(netTopology.cellDnsSecondary)"
        )
        try writeJSON(telephonyPayload, to: files.telephonySpoofFile)

        let networkPayload = NetworkSpoofPayload(
            wifiMacAddress: instance.identity.wifiMACAddress,
            bluetoothMacAddress: instance.identity.bluetoothMACAddress,
            wifiSsid: netTopology.wifiSsid,
            wifiPassphrase: netTopology.wifiPassphrase,
            wifiApBssid: netTopology.wifiApBssid,
            wifiApChannel: String(netTopology.wifiApChannel),
            wifiCountryCode: netTopology.wifiCountryCode,
            wifiLanGateway: netTopology.wifiLanGateway,
            wifiLanClientIp: netTopology.wifiLanClientIp,
            uplinkClientIp: netTopology.uplinkClientIp,
            uplinkGateway: netTopology.uplinkGateway,
            uplinkDns: netTopology.uplinkDns,
            cellInterfaceName: netTopology.cellInterfaceName,
            cellClientIp: netTopology.cellClientIp,
            cellGateway: netTopology.cellGateway,
            adbForwardPort: instance.config.backend == .customQemuHVF ? "5555" : "0"
        )
        try writeJSON(networkPayload, to: files.networkSpoofFile)

        let sensorSpoofTSV = try sensorSpoofBuilder.serializeAsTSV(
            for: profile,
            countryISO: instance.identity.countryISO
        )
        try writeUTF8(sensorSpoofTSV, to: files.sensorSpoofFile)

        let featuresXML = featuresBuilder.buildXML(for: profile.systemFeatures)
        try writeUTF8(featuresXML, to: files.featuresXMLFile)

        guard let firstOEM = profile.build.oemProperties.sorted(by: { $0.key < $1.key }).first else {
            throw MadDroidError.invalidDeviceProfile(
                profileID: profile.id,
                violations: ["oemProperties must contain at least one entry for audit verification"]
            )
        }
        guard let primaryAccel = profile.sensors.first(where: { $0.kind == .accelerometer }) else {
            throw MadDroidError.invalidDeviceProfile(
                profileID: profile.id,
                violations: ["sensors must contain an accelerometer entry"]
            )
        }
        let requiredFeature: String
        if let oemFeature = profile.systemFeatures.first(where: { !$0.hasPrefix("android.") }) {
            requiredFeature = oemFeature
        } else if let nfcFeature = profile.systemFeatures.first(where: { $0 == "android.hardware.nfc" }) {
            requiredFeature = nfcFeature
        } else if let firstFeature = profile.systemFeatures.first {
            requiredFeature = firstFeature
        } else {
            throw MadDroidError.invalidDeviceProfile(
                profileID: profile.id,
                violations: ["systemFeatures must not be empty"]
            )
        }

        let auditExpectation = AuditExpectationPayload(
            profileID: profile.id,
            expectedBrand: profile.build.brand,
            expectedManufacturer: profile.build.manufacturer,
            expectedModel: profile.build.model,
            expectedDevice: profile.build.device,
            expectedFingerprint: profile.build.fingerprint,
            expectedBoardPlatform: profile.soc.boardPlatform,
            expectedHardware: profile.soc.hardwareName,
            expectedCPUHardwareLine: profile.soc.cpuHardwareLine,
            expectedKernelRelease: effectiveKernelRelease,
            expectedGLVendor: profile.gpu.glVendor,
            expectedGLRenderer: profile.gpu.glRenderer,
            expectedVulkanVendorID: profile.gpu.vulkanVendorID,
            expectedVulkanDeviceName: profile.gpu.vulkanDeviceName,
            expectedSerialNumber: instance.identity.serialNumber,
            expectedIMEI: instance.identity.imei,
            expectedWifiMAC: instance.identity.wifiMACAddress,
            requiredOEMPropertyKey: firstOEM.key,
            requiredOEMPropertyValue: firstOEM.value,
            expectedPrimarySensorChip: primaryAccel.chipName,
            requiredSystemFeature: requiredFeature,
            expectedOperatorName: instance.identity.operatorName,
            expectedOperatorNumeric: instance.identity.mcc + instance.identity.mnc
        )
        try writeJSON(auditExpectation, to: files.auditExpectationFile)

        return files
    }

    private func buildEFSPNHex(operatorName: String) -> String {
        // 3GPP TS 31.102 EF_SPN payload inside +CRSM (20 bytes padded with 0xFF, matching 40-char Android default)
        let utf8Bytes = Array(operatorName.utf8.prefix(20))
        var padded = utf8Bytes
        while padded.count < 20 {
            padded.append(0xFF)
        }
        return padded.map { String(format: "%02x", $0) }.joined()
    }

    private func writeUTF8(_ content: String, to url: URL) throws {
        do {
            try Data(content.utf8).write(to: url, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(
                path: url.path,
                operation: "write_stealth_text",
                reason: error.localizedDescription
            )
        }
    }

    private func writeJSON<T: Encodable>(_ value: T, to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data: Data
        do {
            data = try encoder.encode(value)
        } catch {
            throw MadDroidError.encodingFailure(typeName: String(describing: T.self), reason: error.localizedDescription)
        }
        do {
            try data.write(to: url, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(
                path: url.path,
                operation: "write_stealth_json",
                reason: error.localizedDescription
            )
        }
    }
}
