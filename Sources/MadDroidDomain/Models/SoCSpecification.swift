public struct CPUClusterSpec: Codable, Sendable, Equatable, Hashable {
    public let name: String
    public let coreCount: Int
    public let implementerHex: String
    public let architecture: Int
    public let variantHex: String
    public let partHex: String
    public let revision: Int
    public let maxFrequencyKHz: Int
    public let bogoMIPS: String

    public init(
        name: String,
        coreCount: Int,
        implementerHex: String,
        architecture: Int,
        variantHex: String,
        partHex: String,
        revision: Int,
        maxFrequencyKHz: Int,
        bogoMIPS: String
    ) {
        self.name = name
        self.coreCount = coreCount
        self.implementerHex = implementerHex
        self.architecture = architecture
        self.variantHex = variantHex
        self.partHex = partHex
        self.revision = revision
        self.maxFrequencyKHz = maxFrequencyKHz
        self.bogoMIPS = bogoMIPS
    }
}

public struct SoCSpecification: Codable, Sendable, Equatable, Hashable {
    public let vendor: SoCVendor
    public let marketingName: String
    public let socModelCode: String
    public let boardPlatform: String
    public let hardwareName: String
    public let bootHardwareName: String
    public let cpuHardwareLine: String
    public let featuresLine: String
    public let kernelRelease: String
    public let kernelVersionString: String
    public let inputTouchDeviceName: String
    public let batterySupplyName: String
    public let clusters: [CPUClusterSpec]

    public var totalCoreCount: Int {
        clusters.reduce(0) { $0 + $1.coreCount }
    }

    public init(
        vendor: SoCVendor,
        marketingName: String,
        socModelCode: String,
        boardPlatform: String,
        hardwareName: String,
        bootHardwareName: String,
        cpuHardwareLine: String,
        featuresLine: String,
        kernelRelease: String,
        kernelVersionString: String,
        inputTouchDeviceName: String,
        batterySupplyName: String,
        clusters: [CPUClusterSpec]
    ) {
        self.vendor = vendor
        self.marketingName = marketingName
        self.socModelCode = socModelCode
        self.boardPlatform = boardPlatform
        self.hardwareName = hardwareName
        self.bootHardwareName = bootHardwareName
        self.cpuHardwareLine = cpuHardwareLine
        self.featuresLine = featuresLine
        self.kernelRelease = kernelRelease
        self.kernelVersionString = kernelVersionString
        self.inputTouchDeviceName = inputTouchDeviceName
        self.batterySupplyName = batterySupplyName
        self.clusters = clusters
    }
}
