import Foundation
import MadDroidDomain

public actor KeymapEngine {
    private let dispatcher: InputDispatching
    private let mapper: CoordinateMapper
    private let dpadSimulator: DpadTouchSimulator
    private let mouseAimSimulator: MouseAimSimulator
    private var activeProfile: KeymapProfile?
    private var dpadState = DpadDirectionState()

    public init(
        dispatcher: InputDispatching,
        mapper: CoordinateMapper = CoordinateMapper(),
        dpadSimulator: DpadTouchSimulator = DpadTouchSimulator(),
        mouseAimSimulator: MouseAimSimulator = MouseAimSimulator()
    ) {
        self.dispatcher = dispatcher
        self.mapper = mapper
        self.dpadSimulator = dpadSimulator
        self.mouseAimSimulator = mouseAimSimulator
    }

    public func loadProfile(_ profile: KeymapProfile) {
        activeProfile = profile
        dpadState = DpadDirectionState()
    }

    public func handleKeyDown(
        keyCode: UInt16,
        guestWidth: Int,
        guestHeight: Int,
        orientation: DisplayOrientation
    ) async throws {
        guard let profile = activeProfile else { return }
        guard let binding = profile.bindings.first(where: { $0.keyCodes.contains(keyCode) }) else {
            return
        }

        switch binding.action {
        case .tap, .fire:
            let pixel = try mapper.toGuestPixels(
                point: binding.anchor,
                guestWidth: guestWidth,
                guestHeight: guestHeight,
                orientation: orientation
            )
            try await dispatcher.dispatchTap(x: pixel.x, y: pixel.y)

        case .dpadWASD:
            updateDpadState(binding: binding, keyCode: keyCode, pressed: true)
            let start = try mapper.toGuestPixels(
                point: binding.anchor,
                guestWidth: guestWidth,
                guestHeight: guestHeight,
                orientation: orientation
            )
            let targetNormalized = try dpadSimulator.targetPoint(
                anchor: binding.anchor,
                radius: binding.radius,
                state: dpadState
            )
            let end = try mapper.toGuestPixels(
                point: targetNormalized,
                guestWidth: guestWidth,
                guestHeight: guestHeight,
                orientation: orientation
            )
            try await dispatcher.dispatchSwipe(
                startX: start.x,
                startY: start.y,
                endX: end.x,
                endY: end.y,
                durationMilliseconds: 80
            )

        case .swipe, .mouseAim, .macro, .pinchZoom:
            let pixel = try mapper.toGuestPixels(
                point: binding.anchor,
                guestWidth: guestWidth,
                guestHeight: guestHeight,
                orientation: orientation
            )
            try await dispatcher.dispatchTap(x: pixel.x, y: pixel.y)
        }
    }

    public func handleMouseDelta(
        deltaX: Double,
        deltaY: Double,
        guestWidth: Int,
        guestHeight: Int,
        orientation: DisplayOrientation
    ) async throws {
        guard let profile = activeProfile,
              let binding = profile.bindings.first(where: { $0.action == .mouseAim }) else {
            return
        }

        let targetNormalized = try mouseAimSimulator.computeSwipeTarget(
            anchor: binding.anchor,
            deltaX: deltaX,
            deltaY: deltaY,
            sensitivityX: binding.sensitivityX,
            sensitivityY: binding.sensitivityY
        )
        let start = try mapper.toGuestPixels(
            point: binding.anchor,
            guestWidth: guestWidth,
            guestHeight: guestHeight,
            orientation: orientation
        )
        let end = try mapper.toGuestPixels(
            point: targetNormalized,
            guestWidth: guestWidth,
            guestHeight: guestHeight,
            orientation: orientation
        )
        try await dispatcher.dispatchSwipe(
            startX: start.x,
            startY: start.y,
            endX: end.x,
            endY: end.y,
            durationMilliseconds: 16
        )
    }

    public func replayMacro(
        steps: [RecordedStep],
        guestWidth: Int,
        guestHeight: Int,
        orientation: DisplayOrientation
    ) async throws {
        for step in steps {
            if step.delayMilliseconds > 0 {
                try await Task.sleep(nanoseconds: UInt64(step.delayMilliseconds) * 1_000_000)
            }
            let start = try mapper.toGuestPixels(
                point: step.start,
                guestWidth: guestWidth,
                guestHeight: guestHeight,
                orientation: orientation
            )
            let end = try mapper.toGuestPixels(
                point: step.end,
                guestWidth: guestWidth,
                guestHeight: guestHeight,
                orientation: orientation
            )
            if start == end {
                try await dispatcher.dispatchTap(x: start.x, y: start.y)
            } else {
                try await dispatcher.dispatchSwipe(
                    startX: start.x,
                    startY: start.y,
                    endX: end.x,
                    endY: end.y,
                    durationMilliseconds: step.durationMilliseconds
                )
            }
        }
    }

    private func updateDpadState(binding: KeymapBinding, keyCode: UInt16, pressed: Bool) {
        guard binding.keyCodes.count == 4 else { return }
        if keyCode == binding.keyCodes[0] { dpadState.up = pressed }
        if keyCode == binding.keyCodes[1] { dpadState.down = pressed }
        if keyCode == binding.keyCodes[2] { dpadState.left = pressed }
        if keyCode == binding.keyCodes[3] { dpadState.right = pressed }
    }
}
