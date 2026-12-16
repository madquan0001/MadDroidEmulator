import MadDroidDomain

public struct CoordinateMapper: Sendable {
    public init() {}

    public func toGuestPixels(
        point: NormalizedPoint,
        guestWidth: Int,
        guestHeight: Int,
        orientation: DisplayOrientation
    ) throws -> PixelPoint {
        guard guestWidth > 0, guestHeight > 0 else {
            throw MadDroidError.invalidConfiguration(
                field: "guestDisplaySize",
                reason: "Guest width (\(guestWidth)) and height (\(guestHeight)) must be strictly positive"
            )
        }

        let mappedX: Double
        let mappedY: Double

        switch orientation {
        case .portrait:
            mappedX = point.x * Double(guestWidth - 1)
            mappedY = point.y * Double(guestHeight - 1)
        case .landscapeLeft:
            mappedX = point.x * Double(guestHeight - 1)
            mappedY = point.y * Double(guestWidth - 1)
        case .landscapeRight:
            mappedX = (1.0 - point.x) * Double(guestHeight - 1)
            mappedY = (1.0 - point.y) * Double(guestWidth - 1)
        }

        return PixelPoint(x: Int(mappedX.rounded()), y: Int(mappedY.rounded()))
    }
}
