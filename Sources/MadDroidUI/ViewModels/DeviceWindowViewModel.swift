import Foundation
import MadDroidDomain
import MadDroidInfrastructure
import MadDroidInput
import MadDroidRenderer
import Observation

@MainActor
@Observable
public final class DeviceWindowViewModel {
    public let instance: VirtualMachineInstance
    public let profile: DeviceProfile
    public let renderer: MetalDisplayRenderer
    public var orientation: DisplayOrientation
    public var lastError: String?
    public var auditReport: AuditReport?

    private let guestBridge: GuestBridge
    private let auditor: DeviceAuditing
    private let captureStream: ScreenCaptureStream
    private let directInput: DirectInputClient?
    private let inputQueue = DispatchQueue(label: "com.maddroid.direct.input", qos: .userInteractive)
    private let coordinateMapper = CoordinateMapper()

    private var activePointerUsedDirect = false
    private var lastMovedGuestPixel: (x: Int, y: Int)?
    private var fallbackDragStart: (x: Int, y: Int)?

    public init(
        instance: VirtualMachineInstance,
        profile: DeviceProfile,
        guestBridge: GuestBridge,
        auditor: DeviceAuditing
    ) throws {
        self.instance = instance
        self.profile = profile
        self.orientation = instance.config.orientation
        self.guestBridge = guestBridge
        self.auditor = auditor
        self.renderer = try MetalDisplayRenderer()
        self.captureStream = ScreenCaptureStream(guestBridge: guestBridge, frameRing: renderer.frameRing)
        if instance.config.backend == .customQemuHVF {
            self.directInput = DirectInputClient(port: instance.directInputPort)
        } else {
            self.directInput = nil
        }
    }

    public func startStream() async {
        do {
            let qmpPaths: [String]
            if instance.config.backend == .customQemuHVF {
                qmpPaths = [instance.qmpFrameSocketPath, instance.qmpControlSocketPath]
            } else {
                qmpPaths = []
            }
            let fps = min(instance.config.maxFPS, 30)
            try await captureStream.start(serial: instance.adbSerial, qmpSocketPaths: qmpPaths, targetFPS: fps)
            if let client = directInput {
                inputQueue.async {
                    client.prewarm()
                }
            }
            let bridge = guestBridge
            let serial = instance.adbSerial
            Task {
                try? await bridge.sendKeyEvent(serial: serial, androidKeyCode: 224)
            }
        } catch {
            lastError = String(describing: error)
        }
    }

    public func stopStream() async {
        directInput?.disconnect()
        await captureStream.stop()
    }

    public func handlePointerEvent(phase: DevicePointerPhase, normalizedX: Double, normalizedY: Double) {
        guard let point = try? NormalizedPoint(x: normalizedX, y: normalizedY),
              let pixel = try? coordinateMapper.toGuestPixels(
                  point: point,
                  guestWidth: instance.config.displayWidth,
                  guestHeight: instance.config.displayHeight,
                  orientation: orientation
              ) else {
            return
        }

        switch phase {
        case .down:
            lastMovedGuestPixel = (pixel.x, pixel.y)
            if let client = directInput {
                let sent = client.sendTouchDown(x: pixel.x, y: pixel.y)
                activePointerUsedDirect = sent
                if !sent {
                    fallbackDragStart = (pixel.x, pixel.y)
                }
            } else {
                activePointerUsedDirect = false
                fallbackDragStart = (pixel.x, pixel.y)
            }

        case .moved:
            if activePointerUsedDirect, let client = directInput {
                if let prev = lastMovedGuestPixel, prev.x == pixel.x, prev.y == pixel.y {
                    return
                }
                lastMovedGuestPixel = (pixel.x, pixel.y)
                inputQueue.async {
                    client.sendTouchMove(x: pixel.x, y: pixel.y)
                }
            }

        case .up:
            lastMovedGuestPixel = nil
            if activePointerUsedDirect, let client = directInput {
                activePointerUsedDirect = false
                inputQueue.async {
                    client.sendTouchUp()
                }
            } else if let start = fallbackDragStart {
                fallbackDragStart = nil
                let dx = pixel.x - start.x
                let dy = pixel.y - start.y
                let distSq = dx * dx + dy * dy
                let bridge = guestBridge
                let serial = instance.adbSerial
                Task {
                    do {
                        if distSq > 400 {
                            try await bridge.sendSwipe(
                                serial: serial,
                                startX: start.x,
                                startY: start.y,
                                endX: pixel.x,
                                endY: pixel.y,
                                durationMilliseconds: 180
                            )
                        } else {
                            try await bridge.sendTap(serial: serial, x: pixel.x, y: pixel.y)
                        }
                    } catch {
                        await MainActor.run {
                            self.lastError = String(describing: error)
                        }
                    }
                }
            }
        }
    }

    public func handleScroll(normalizedX: Double, normalizedY: Double, deltaX: Double, deltaY: Double) {
        guard let point = try? NormalizedPoint(x: normalizedX, y: normalizedY),
              let center = try? coordinateMapper.toGuestPixels(
                  point: point,
                  guestWidth: instance.config.displayWidth,
                  guestHeight: instance.config.displayHeight,
                  orientation: orientation
              ) else {
            return
        }
        let stepX = max(-360, min(360, Int(deltaX * 6.0)))
        let stepY = max(-360, min(360, Int(deltaY * 6.0)))
        let endX = max(0, min(instance.config.displayWidth - 1, center.x + stepX))
        let endY = max(0, min(instance.config.displayHeight - 1, center.y + stepY))

        if let client = directInput {
            inputQueue.async {
                if client.sendTouchDown(x: center.x, y: center.y) {
                    let steps = 4
                    for s in 1...steps {
                        let ix = center.x + ((endX - center.x) * s) / steps
                        let iy = center.y + ((endY - center.y) * s) / steps
                        usleep(8_000)
                        client.sendTouchMove(x: ix, y: iy)
                    }
                    usleep(6_000)
                    client.sendTouchUp()
                }
            }
            return
        }

        let bridge = guestBridge
        let serial = instance.adbSerial
        Task {
            try? await bridge.sendSwipe(
                serial: serial,
                startX: center.x,
                startY: center.y,
                endX: endX,
                endY: endY,
                durationMilliseconds: 120
            )
        }
    }

    public func handleMacKeyPress(macKeyCode: UInt16, characters: String) {
        // Map common macOS keycodes to Linux EV_KEY codes for sub-ms direct uinput injection.
        let linuxKey: Int32?
        switch macKeyCode {
        case 53: linuxKey = 158 // Esc -> KEY_BACK
        case 36, 76: linuxKey = 28 // Return/Enter -> KEY_ENTER
        case 51: linuxKey = 14 // Backspace -> KEY_BACKSPACE
        case 117: linuxKey = 111 // Forward Delete -> KEY_DELETE
        case 126: linuxKey = 103 // Up -> KEY_UP
        case 125: linuxKey = 108 // Down -> KEY_DOWN
        case 123: linuxKey = 105 // Left -> KEY_LEFT
        case 124: linuxKey = 106 // Right -> KEY_RIGHT
        default: linuxKey = nil
        }

        if let code = linuxKey, let client = directInput {
            inputQueue.async {
                if !client.sendLinuxKeyTap(code: code) {
                    Task { await self.sendFallbackAndroidKey(forMacKey: macKeyCode) }
                }
            }
            return
        }

        if let code = linuxKey {
            _ = code
            Task { await sendFallbackAndroidKey(forMacKey: macKeyCode) }
            return
        }

        // Printable ASCII text -> send cleanly via adb shell input text
        let printable = characters.filter { ch in
            if let ascii = ch.asciiValue {
                return ascii >= 32 && ascii <= 126
            }
            return false
        }
        guard !printable.isEmpty else { return }
        let escaped = escapeForAndroidInputText(printable)
        let bridge = guestBridge
        let serial = instance.adbSerial
        Task {
            _ = try? await bridge.executeShell(serial: serial, command: "input text '\(escaped)'")
        }
    }

    public func sendAndroidKey(_ keyCode: Int) async {
        // Use sub-ms direct uinput channel for Back/Home/Recents/Power/Volume when available.
        let directLinuxCode: Int32?
        switch keyCode {
        case 4: directLinuxCode = 158    // KEYCODE_BACK -> KEY_BACK
        case 3: directLinuxCode = 172    // KEYCODE_HOME -> KEY_HOMEPAGE
        case 187: directLinuxCode = 580  // KEYCODE_APP_SWITCH -> KEY_APPSELECT
        case 24: directLinuxCode = 115   // KEYCODE_VOLUME_UP
        case 25: directLinuxCode = 114   // KEYCODE_VOLUME_DOWN
        case 26: directLinuxCode = 116   // KEYCODE_POWER
        default: directLinuxCode = nil
        }
        if let linuxCode = directLinuxCode, let client = directInput, client.sendLinuxKeyTap(code: linuxCode) {
            return
        }
        do {
            try await guestBridge.sendKeyEvent(serial: instance.adbSerial, androidKeyCode: keyCode)
        } catch {
            lastError = String(describing: error)
        }
    }

    public func toggleOrientation() {
        switch orientation {
        case .portrait:
            orientation = .landscapeLeft
        case .landscapeLeft:
            orientation = .landscapeRight
        case .landscapeRight:
            orientation = .portrait
        }
        renderer.orientation = orientation
    }

    public func runAudit() async {
        do {
            auditReport = try await auditor.runAudit(instance: instance, profile: profile)
            lastError = nil
        } catch {
            lastError = String(describing: error)
        }
    }

    private func sendFallbackAndroidKey(forMacKey macKeyCode: UInt16) async {
        let androidKey: Int?
        switch macKeyCode {
        case 53: androidKey = 4   // BACK
        case 36, 76: androidKey = 66 // ENTER
        case 51: androidKey = 67  // DEL (Backspace)
        case 117: androidKey = 112 // FORWARD_DEL
        case 126: androidKey = 19 // DPAD_UP
        case 125: androidKey = 20 // DPAD_DOWN
        case 123: androidKey = 21 // DPAD_LEFT
        case 124: androidKey = 22 // DPAD_RIGHT
        default: androidKey = nil
        }
        if let key = androidKey {
            try? await guestBridge.sendKeyEvent(serial: instance.adbSerial, androidKeyCode: key)
        }
    }

    private func escapeForAndroidInputText(_ raw: String) -> String {
        var out = ""
        for ch in raw {
            if ch == " " {
                out.append("%s")
            } else if ch == "'" {
                out.append("'\\''")
            } else {
                out.append(ch)
            }
        }
        return out
    }
}
