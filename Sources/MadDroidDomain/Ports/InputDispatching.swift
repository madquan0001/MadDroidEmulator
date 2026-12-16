public protocol InputDispatching: Sendable {
    func dispatchTap(x: Int, y: Int) async throws
    func dispatchSwipe(startX: Int, startY: Int, endX: Int, endY: Int, durationMilliseconds: Int) async throws
    func dispatchKeyEvent(androidKeyCode: Int) async throws
}
