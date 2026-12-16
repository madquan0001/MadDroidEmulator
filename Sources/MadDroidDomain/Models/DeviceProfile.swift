public struct DeviceProfile: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let manufacturer: DeviceManufacturer
    public let marketingName: String
    public let modelCode: String
    public let codename: String
    public let architecture: ArchitectureKind
    public let ramMegabytes: Int
    public let storageGigabytes: Int
    public let soc: SoCSpecification
    public let gpu: GPUSpecification
    public let display: DisplaySpecification
    public let build: PartitionBuildProperties
    public let telephony: TelephonySpecification
    public let battery: BatterySpecification
    public let sensors: [SensorHardwareSpec]
    public let systemFeatures: [String]
    public let userAgentTemplate: String

    public init(
        id: String,
        manufacturer: DeviceManufacturer,
        marketingName: String,
        modelCode: String,
        codename: String,
        architecture: ArchitectureKind,
        ramMegabytes: Int,
        storageGigabytes: Int,
        soc: SoCSpecification,
        gpu: GPUSpecification,
        display: DisplaySpecification,
        build: PartitionBuildProperties,
        telephony: TelephonySpecification,
        battery: BatterySpecification,
        sensors: [SensorHardwareSpec],
        systemFeatures: [String],
        userAgentTemplate: String
    ) {
        self.id = id
        self.manufacturer = manufacturer
        self.marketingName = marketingName
        self.modelCode = modelCode
        self.codename = codename
        self.architecture = architecture
        self.ramMegabytes = ramMegabytes
        self.storageGigabytes = storageGigabytes
        self.soc = soc
        self.gpu = gpu
        self.display = display
        self.build = build
        self.telephony = telephony
        self.battery = battery
        self.sensors = sensors
        self.systemFeatures = systemFeatures
        self.userAgentTemplate = userAgentTemplate
    }
}
