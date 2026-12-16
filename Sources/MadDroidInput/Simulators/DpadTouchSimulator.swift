import Foundation
import MadDroidDomain

public struct DpadDirectionState: Sendable, Equatable {
    public var up: Bool
    public var down: Bool
    public var left: Bool
    public var right: Bool

    public init(up: Bool = false, down: Bool = false, left: Bool = false, right: Bool = false) {
        self.up = up
        self.down = down
        self.left = left
        self.right = right
    }

    public var isNeutral: Bool {
        !up && !down && !left && !right
    }
}

public struct DpadTouchSimulator: Sendable {
    public init() {}

    public func targetPoint(
        anchor: NormalizedPoint,
        radius: Double,
        state: DpadDirectionState
    ) throws -> NormalizedPoint {
        guard radius > 0.0, radius <= 0.5 else {
            throw MadDroidError.invalidConfiguration(
                field: "dpad.radius",
                reason: "D-pad radius \(radius) must be in (0.0, 0.5]"
            )
        }

        var dx = 0.0
        var dy = 0.0
        if state.right { dx += 1.0 }
        if state.left { dx -= 1.0 }
        if state.down { dy += 1.0 }
        if state.up { dy -= 1.0 }

        let magnitude = sqrt(dx * dx + dy * dy)
        if magnitude == 0.0 {
            return anchor
        }

        let clampedX = min(1.0, max(0.0, anchor.x + (dx / magnitude) * radius))
        let clampedY = min(1.0, max(0.0, anchor.y + (dy / magnitude) * radius))
        return try NormalizedPoint(x: clampedX, y: clampedY)
    }
}
