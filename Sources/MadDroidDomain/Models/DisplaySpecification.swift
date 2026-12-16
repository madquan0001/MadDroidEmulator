public struct DisplaySpecification: Codable, Sendable, Equatable, Hashable {
    public let widthPixels: Int
    public let heightPixels: Int
    public let densityDPI: Int
    public let refreshRateHz: Int
    public let hasPunchHoleCutout: Bool
    public let supportsWideColorGamut: Bool
    public let supportsHDR10: Bool

    public init(
        widthPixels: Int,
        heightPixels: Int,
        densityDPI: Int,
        refreshRateHz: Int,
        hasPunchHoleCutout: Bool,
        supportsWideColorGamut: Bool,
        supportsHDR10: Bool
    ) {
        self.widthPixels = widthPixels
        self.heightPixels = heightPixels
        self.densityDPI = densityDPI
        self.refreshRateHz = refreshRateHz
        self.hasPunchHoleCutout = hasPunchHoleCutout
        self.supportsWideColorGamut = supportsWideColorGamut
        self.supportsHDR10 = supportsHDR10
    }
}
