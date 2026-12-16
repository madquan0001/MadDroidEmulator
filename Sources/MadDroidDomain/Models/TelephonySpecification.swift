public struct TelephonySpecification: Codable, Sendable, Equatable, Hashable {
    public let tacPrefixes: [String]
    public let wifiOUIPrefixes: [String]
    public let bluetoothOUIPrefixes: [String]
    public let serialPrefix: String
    public let serialLength: Int
    public let defaultCountryISO: String
    public let defaultMCC: String
    public let defaultMNC: String
    public let defaultOperatorName: String
    public let defaultTimezone: String
    public let defaultLocale: String

    public init(
        tacPrefixes: [String],
        wifiOUIPrefixes: [String],
        bluetoothOUIPrefixes: [String],
        serialPrefix: String,
        serialLength: Int,
        defaultCountryISO: String,
        defaultMCC: String,
        defaultMNC: String,
        defaultOperatorName: String,
        defaultTimezone: String,
        defaultLocale: String
    ) {
        self.tacPrefixes = tacPrefixes
        self.wifiOUIPrefixes = wifiOUIPrefixes
        self.bluetoothOUIPrefixes = bluetoothOUIPrefixes
        self.serialPrefix = serialPrefix
        self.serialLength = serialLength
        self.defaultCountryISO = defaultCountryISO
        self.defaultMCC = defaultMCC
        self.defaultMNC = defaultMNC
        self.defaultOperatorName = defaultOperatorName
        self.defaultTimezone = defaultTimezone
        self.defaultLocale = defaultLocale
    }
}
