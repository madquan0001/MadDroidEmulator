import MadDroidDomain

public struct MouseAimSimulator: Sendable {
    public init() {}

    public func computeSwipeTarget(
        anchor: NormalizedPoint,
        deltaX: Double,
        deltaY: Double,
        sensitivityX: Double,
        sensitivityY: Double
    ) throws -> NormalizedPoint {
        guard sensitivityX > 0.0, sensitivityY > 0.0 else {
            throw MadDroidError.invalidConfiguration(
                field: "mouseAim.sensitivity",
                reason: "Mouse aim sensitivities must be strictly positive"
            )
        }

        let targetX = min(1.0, max(0.0, anchor.x + deltaX * sensitivityX))
        let targetY = min(1.0, max(0.0, anchor.y + deltaY * sensitivityY))
        return try NormalizedPoint(x: targetX, y: targetY)
    }
}
