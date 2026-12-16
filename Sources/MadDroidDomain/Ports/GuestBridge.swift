import Foundation

public protocol GuestBridge: Sendable {
    func waitUntilBootCompleted(serial: String, timeoutSeconds: Int) async throws
    func executeShell(serial: String, command: String) async throws -> String
    func pushFile(serial: String, localURL: URL, remotePath: String) async throws
    func pullFile(serial: String, remotePath: String, localURL: URL) async throws
    func installAPK(serial: String, apkURL: URL) async throws
    func capturePNGScreenshot(serial: String) async throws -> Data
    func sendKeyEvent(serial: String, androidKeyCode: Int) async throws
    func sendTap(serial: String, x: Int, y: Int) async throws
    func sendSwipe(serial: String, startX: Int, startY: Int, endX: Int, endY: Int, durationMilliseconds: Int) async throws
}
