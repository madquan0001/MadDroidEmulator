import Foundation
import MadDroidDomain

public struct ADBInputDispatcher: InputDispatching {
    private let serial: String
    private let guestBridge: GuestBridge

    public init(serial: String, guestBridge: GuestBridge) {
        self.serial = serial
        self.guestBridge = guestBridge
    }

    public func dispatchTap(x: Int, y: Int) async throws {
        try await guestBridge.sendTap(serial: serial, x: x, y: y)
    }

    public func dispatchSwipe(
        startX: Int,
        startY: Int,
        endX: Int,
        endY: Int,
        durationMilliseconds: Int
    ) async throws {
        try await guestBridge.sendSwipe(
            serial: serial,
            startX: startX,
            startY: startY,
            endX: endX,
            endY: endY,
            durationMilliseconds: durationMilliseconds
        )
    }

    public func dispatchKeyEvent(androidKeyCode: Int) async throws {
        try await guestBridge.sendKeyEvent(serial: serial, androidKeyCode: androidKeyCode)
    }
}
