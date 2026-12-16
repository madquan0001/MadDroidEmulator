import Foundation

public struct GPUSpoofPayload: Codable, Sendable, Equatable {
    public let glVendor: String
    public let glRenderer: String
    public let glVersion: String
    public let glShadingLanguageVersion: String
    public let eglVendor: String
    public let vulkanVendorID: UInt32
    public let vulkanDeviceID: UInt32
    public let vulkanDriverVersion: UInt32
    public let vulkanAPIVersion: UInt32
    public let vulkanDeviceName: String

    public init(
        glVendor: String,
        glRenderer: String,
        glVersion: String,
        glShadingLanguageVersion: String,
        eglVendor: String,
        vulkanVendorID: UInt32,
        vulkanDeviceID: UInt32,
        vulkanDriverVersion: UInt32,
        vulkanAPIVersion: UInt32,
        vulkanDeviceName: String
    ) {
        self.glVendor = glVendor
        self.glRenderer = glRenderer
        self.glVersion = glVersion
        self.glShadingLanguageVersion = glShadingLanguageVersion
        self.eglVendor = eglVendor
        self.vulkanVendorID = vulkanVendorID
        self.vulkanDeviceID = vulkanDeviceID
        self.vulkanDriverVersion = vulkanDriverVersion
        self.vulkanAPIVersion = vulkanAPIVersion
        self.vulkanDeviceName = vulkanDeviceName
    }
}

public struct AuditExpectationPayload: Codable, Sendable, Equatable {
    public let profileID: String
    public let expectedBrand: String
    public let expectedManufacturer: String
    public let expectedModel: String
    public let expectedDevice: String
    public let expectedFingerprint: String
    public let expectedBoardPlatform: String
    public let expectedHardware: String
    public let expectedCPUHardwareLine: String
    public let expectedKernelRelease: String
    public let expectedGLVendor: String
    public let expectedGLRenderer: String
    public let expectedVulkanVendorID: UInt32
    public let expectedVulkanDeviceName: String
    public let expectedSerialNumber: String
    public let expectedIMEI: String
    public let expectedWifiMAC: String
    public let requiredOEMPropertyKey: String
    public let requiredOEMPropertyValue: String
    public let expectedPrimarySensorChip: String
    public let requiredSystemFeature: String
    public let expectedOperatorName: String
    public let expectedOperatorNumeric: String

    public init(
        profileID: String,
        expectedBrand: String,
        expectedManufacturer: String,
        expectedModel: String,
        expectedDevice: String,
        expectedFingerprint: String,
        expectedBoardPlatform: String,
        expectedHardware: String,
        expectedCPUHardwareLine: String,
        expectedKernelRelease: String,
        expectedGLVendor: String,
        expectedGLRenderer: String,
        expectedVulkanVendorID: UInt32,
        expectedVulkanDeviceName: String,
        expectedSerialNumber: String,
        expectedIMEI: String,
        expectedWifiMAC: String,
        requiredOEMPropertyKey: String,
        requiredOEMPropertyValue: String,
        expectedPrimarySensorChip: String,
        requiredSystemFeature: String,
        expectedOperatorName: String,
        expectedOperatorNumeric: String
    ) {
        self.profileID = profileID
        self.expectedBrand = expectedBrand
        self.expectedManufacturer = expectedManufacturer
        self.expectedModel = expectedModel
        self.expectedDevice = expectedDevice
        self.expectedFingerprint = expectedFingerprint
        self.expectedBoardPlatform = expectedBoardPlatform
        self.expectedHardware = expectedHardware
        self.expectedCPUHardwareLine = expectedCPUHardwareLine
        self.expectedKernelRelease = expectedKernelRelease
        self.expectedGLVendor = expectedGLVendor
        self.expectedGLRenderer = expectedGLRenderer
        self.expectedVulkanVendorID = expectedVulkanVendorID
        self.expectedVulkanDeviceName = expectedVulkanDeviceName
        self.expectedSerialNumber = expectedSerialNumber
        self.expectedIMEI = expectedIMEI
        self.expectedWifiMAC = expectedWifiMAC
        self.requiredOEMPropertyKey = requiredOEMPropertyKey
        self.requiredOEMPropertyValue = requiredOEMPropertyValue
        self.expectedPrimarySensorChip = expectedPrimarySensorChip
        self.requiredSystemFeature = requiredSystemFeature
        self.expectedOperatorName = expectedOperatorName
        self.expectedOperatorNumeric = expectedOperatorNumeric
    }
}

public struct TelephonySpoofPayload: Codable, Sendable, Equatable {
    public let imei: String
    public let imsi: String
    public let iccid: String
    public let mcc: String
    public let mnc: String
    public let operatorNumeric: String
    public let operatorName: String
    public let operatorShortName: String
    public let countryISO: String
    public let basebandVersion: String
    public let manufacturer: String
    public let model: String
    public let spnHex: String
    public let cellInterfaceName: String
    public let cellIpAddress: String
    public let cellGateway: String
    public let cellDns: String

    public init(
        imei: String,
        imsi: String,
        iccid: String,
        mcc: String,
        mnc: String,
        operatorNumeric: String,
        operatorName: String,
        operatorShortName: String,
        countryISO: String,
        basebandVersion: String,
        manufacturer: String,
        model: String,
        spnHex: String,
        cellInterfaceName: String = "rmnet_data0",
        cellIpAddress: String = "100.64.65.20/24",
        cellGateway: String = "100.64.65.1",
        cellDns: String = "1.1.1.1 8.8.8.8"
    ) {
        self.imei = imei
        self.imsi = imsi
        self.iccid = iccid
        self.mcc = mcc
        self.mnc = mnc
        self.operatorNumeric = operatorNumeric
        self.operatorName = operatorName
        self.operatorShortName = operatorShortName
        self.countryISO = countryISO
        self.basebandVersion = basebandVersion
        self.manufacturer = manufacturer
        self.model = model
        self.spnHex = spnHex
        self.cellInterfaceName = cellInterfaceName
        self.cellIpAddress = cellIpAddress
        self.cellGateway = cellGateway
        self.cellDns = cellDns
    }
}

public struct NetworkSpoofPayload: Codable, Sendable, Equatable {
    public let wifiMacAddress: String
    public let bluetoothMacAddress: String
    public let wifiSsid: String
    public let wifiPassphrase: String
    public let wifiApBssid: String
    public let wifiApChannel: String
    public let wifiCountryCode: String
    public let wifiLanGateway: String
    public let wifiLanClientIp: String
    public let uplinkClientIp: String
    public let uplinkGateway: String
    public let uplinkDns: String
    public let cellInterfaceName: String
    public let cellClientIp: String
    public let cellGateway: String
    public let adbForwardPort: String

    public init(
        wifiMacAddress: String,
        bluetoothMacAddress: String,
        wifiSsid: String = "HomeWiFi_5G_A4C2",
        wifiPassphrase: String = "HomeNet2024A4!",
        wifiApBssid: String = "c0:25:e9:41:8a:1c",
        wifiApChannel: String = "36",
        wifiCountryCode: String = "VN",
        wifiLanGateway: String = "192.168.1.1",
        wifiLanClientIp: String = "192.168.1.108",
        uplinkClientIp: String = "100.64.64.10",
        uplinkGateway: String = "100.64.64.1",
        uplinkDns: String = "100.64.64.2",
        cellInterfaceName: String = "rmnet_data0",
        cellClientIp: String = "100.64.65.20",
        cellGateway: String = "100.64.65.1",
        adbForwardPort: String = "0"
    ) {
        self.wifiMacAddress = wifiMacAddress
        self.bluetoothMacAddress = bluetoothMacAddress
        self.wifiSsid = wifiSsid
        self.wifiPassphrase = wifiPassphrase
        self.wifiApBssid = wifiApBssid
        self.wifiApChannel = wifiApChannel
        self.wifiCountryCode = wifiCountryCode
        self.wifiLanGateway = wifiLanGateway
        self.wifiLanClientIp = wifiLanClientIp
        self.uplinkClientIp = uplinkClientIp
        self.uplinkGateway = uplinkGateway
        self.uplinkDns = uplinkDns
        self.cellInterfaceName = cellInterfaceName
        self.cellClientIp = cellClientIp
        self.cellGateway = cellGateway
        self.adbForwardPort = adbForwardPort
    }
}

public struct StealthPayloadFiles: Sendable, Equatable {
    public let propsFile: URL
    public let cpuInfoFile: URL
    public let versionFile: URL
    public let cmdlineFile: URL
    public let gpuSpoofFile: URL
    public let telephonySpoofFile: URL
    public let networkSpoofFile: URL
    public let sensorSpoofFile: URL
    public let featuresXMLFile: URL
    public let auditExpectationFile: URL

    public init(stealthDirectory: URL) {
        self.propsFile = stealthDirectory.appendingPathComponent("props.env")
        self.cpuInfoFile = stealthDirectory.appendingPathComponent("cpuinfo.fake")
        self.versionFile = stealthDirectory.appendingPathComponent("version.fake")
        self.cmdlineFile = stealthDirectory.appendingPathComponent("cmdline.fake")
        self.gpuSpoofFile = stealthDirectory.appendingPathComponent("gpu_spoof.json")
        self.telephonySpoofFile = stealthDirectory.appendingPathComponent("telephony_spoof.json")
        self.networkSpoofFile = stealthDirectory.appendingPathComponent("network_spoof.json")
        self.sensorSpoofFile = stealthDirectory.appendingPathComponent("sensor_spoof.tsv")
        self.featuresXMLFile = stealthDirectory.appendingPathComponent("maddroid_device_features.xml")
        self.auditExpectationFile = stealthDirectory.appendingPathComponent("audit_expected.json")
    }
}
