import MadDroidDomain

public struct NormalizedPoint: Codable, Sendable, Equatable, Hashable {
    public let x: Double
    public let y: Double

    public init(x: Double, y: Double) throws {
        guard x >= 0.0, x <= 1.0, y >= 0.0, y <= 1.0 else {
            throw MadDroidError.invalidConfiguration(
                field: "NormalizedPoint",
                reason: "Coordinates (\(x), \(y)) must be within 0.0...1.0"
            )
        }
        self.x = x
        self.y = y
    }
}

public struct PixelPoint: Sendable, Equatable, Hashable {
    public let x: Int
    public let y: Int

    public init(x: Int, y: Int) {
        self.x = x
        self.y = y
    }
}
