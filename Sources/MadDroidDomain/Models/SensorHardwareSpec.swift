public struct SensorHardwareSpec: Codable, Sendable, Equatable, Hashable {
    public let kind: SensorKind
    public let vendor: String
    public let chipName: String
    public let baselineValues: [Double]
    public let jitterSigma: Double

    public init(
        kind: SensorKind,
        vendor: String,
        chipName: String,
        baselineValues: [Double],
        jitterSigma: Double
    ) {
        self.kind = kind
        self.vendor = vendor
        self.chipName = chipName
        self.baselineValues = baselineValues
        self.jitterSigma = jitterSigma
    }
}

public struct BatterySpecification: Codable, Sendable, Equatable, Hashable {
    public let capacityMah: Int
    public let initialPercent: Int
    public let nominalVoltageMillivolts: Int
    public let nominalTemperatureDeciCelsius: Int
    public let technology: String

    public init(
        capacityMah: Int,
        initialPercent: Int,
        nominalVoltageMillivolts: Int,
        nominalTemperatureDeciCelsius: Int,
        technology: String
    ) {
        self.capacityMah = capacityMah
        self.initialPercent = initialPercent
        self.nominalVoltageMillivolts = nominalVoltageMillivolts
        self.nominalTemperatureDeciCelsius = nominalTemperatureDeciCelsius
        self.technology = technology
    }
}
