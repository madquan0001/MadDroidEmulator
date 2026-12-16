public struct PartitionBuildProperties: Codable, Sendable, Equatable, Hashable {
    public let brand: String
    public let manufacturer: String
    public let model: String
    public let device: String
    public let productName: String
    public let board: String
    public let buildID: String
    public let displayID: String
    public let incremental: String
    public let releaseVersion: String
    public let sdkInt: Int
    public let securityPatchDate: String
    public let fingerprint: String
    public let buildDescription: String
    public let buildTags: String
    public let buildType: String
    public let buildUser: String
    public let buildHost: String
    public let buildDateUTC: Int
    public let firstAPILevel: Int
    public let oemProperties: [String: String]

    public init(
        brand: String,
        manufacturer: String,
        model: String,
        device: String,
        productName: String,
        board: String,
        buildID: String,
        displayID: String,
        incremental: String,
        releaseVersion: String,
        sdkInt: Int,
        securityPatchDate: String,
        fingerprint: String,
        buildDescription: String,
        buildTags: String,
        buildType: String,
        buildUser: String,
        buildHost: String,
        buildDateUTC: Int,
        firstAPILevel: Int,
        oemProperties: [String: String]
    ) {
        self.brand = brand
        self.manufacturer = manufacturer
        self.model = model
        self.device = device
        self.productName = productName
        self.board = board
        self.buildID = buildID
        self.displayID = displayID
        self.incremental = incremental
        self.releaseVersion = releaseVersion
        self.sdkInt = sdkInt
        self.securityPatchDate = securityPatchDate
        self.fingerprint = fingerprint
        self.buildDescription = buildDescription
        self.buildTags = buildTags
        self.buildType = buildType
        self.buildUser = buildUser
        self.buildHost = buildHost
        self.buildDateUTC = buildDateUTC
        self.firstAPILevel = firstAPILevel
        self.oemProperties = oemProperties
    }
}
