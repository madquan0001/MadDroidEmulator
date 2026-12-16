import AppKit
import MadDroidRenderer
import MetalKit
import SwiftUI

public enum DevicePointerPhase: Sendable {
    case down
    case moved
    case up
}

public struct MetalDeviceView: NSViewRepresentable {
    public let renderer: MetalDisplayRenderer
    public let onPointerEvent: (DevicePointerPhase, Double, Double) -> Void
    public let onScrollDelta: (Double, Double, Double, Double) -> Void
    public let onKeyPress: (UInt16, String) -> Void

    public init(
        renderer: MetalDisplayRenderer,
        onPointerEvent: @escaping (DevicePointerPhase, Double, Double) -> Void,
        onScrollDelta: @escaping (Double, Double, Double, Double) -> Void = { _, _, _, _ in },
        onKeyPress: @escaping (UInt16, String) -> Void = { _, _ in }
    ) {
        self.renderer = renderer
        self.onPointerEvent = onPointerEvent
        self.onScrollDelta = onScrollDelta
        self.onKeyPress = onKeyPress
    }

    public func makeNSView(context: Context) -> InteractiveMetalView {
        let view = InteractiveMetalView(frame: NSRect(x: 0, y: 0, width: 420, height: 740), device: renderer.device)
        view.colorPixelFormat = .bgra8Unorm
        view.clearColor = MTLClearColor(red: 0.06, green: 0.06, blue: 0.08, alpha: 1.0)
        view.preferredFramesPerSecond = 60
        view.enableSetNeedsDisplay = false
        view.isPaused = false
        view.delegate = renderer
        view.rendererRef = renderer
        view.onPointerEvent = onPointerEvent
        view.onScrollDelta = onScrollDelta
        view.onKeyPress = onKeyPress
        return view
    }

    public func updateNSView(_ nsView: InteractiveMetalView, context: Context) {
        nsView.rendererRef = renderer
        nsView.onPointerEvent = onPointerEvent
        nsView.onScrollDelta = onScrollDelta
        nsView.onKeyPress = onKeyPress
    }
}

public final class InteractiveMetalView: MTKView {
    public weak var rendererRef: MetalDisplayRenderer?
    public var onPointerEvent: ((DevicePointerPhase, Double, Double) -> Void)?
    public var onScrollDelta: ((Double, Double, Double, Double) -> Void)?
    public var onKeyPress: ((UInt16, String) -> Void)?

    private var pointerActive = false
    private var lastScrollSentAt: TimeInterval = 0

    public override var acceptsFirstResponder: Bool { true }

    public override func mouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        let local = convert(event.locationInWindow, from: nil)
        guard let norm = normalizedContentPoint(for: local) else { return }
        pointerActive = true
        onPointerEvent?(.down, norm.x, norm.y)
    }

    public override func mouseDragged(with event: NSEvent) {
        guard pointerActive else { return }
        let local = convert(event.locationInWindow, from: nil)
        guard let norm = normalizedContentPoint(for: local) else { return }
        onPointerEvent?(.moved, norm.x, norm.y)
    }

    public override func mouseUp(with event: NSEvent) {
        guard pointerActive else { return }
        pointerActive = false
        let local = convert(event.locationInWindow, from: nil)
        guard let norm = normalizedContentPoint(for: local) else { return }
        onPointerEvent?(.up, norm.x, norm.y)
    }

    public override func scrollWheel(with event: NSEvent) {
        let now = Date().timeIntervalSinceReferenceDate
        guard now - lastScrollSentAt >= 0.08 else { return }
        let dy = Double(event.scrollingDeltaY)
        let dx = Double(event.scrollingDeltaX)
        guard abs(dy) > 1.0 || abs(dx) > 1.0 else { return }
        let local = convert(event.locationInWindow, from: nil)
        guard let norm = normalizedContentPoint(for: local) else { return }
        lastScrollSentAt = now
        onScrollDelta?(norm.x, norm.y, dx, dy)
    }

    public override func keyDown(with event: NSEvent) {
        let chars: String
        if let c = event.characters {
            chars = c
        } else {
            chars = ""
        }
        onKeyPress?(event.keyCode, chars)
    }

    private func normalizedContentPoint(for local: NSPoint) -> (x: Double, y: Double)? {
        guard bounds.width > 0, bounds.height > 0 else { return nil }
        var contentRect = bounds
        if let renderer = rendererRef, let texture = renderer.frameRing.latestTexture() {
            let texW: CGFloat
            let texH: CGFloat
            switch renderer.orientation {
            case .portrait:
                texW = CGFloat(texture.width)
                texH = CGFloat(texture.height)
            case .landscapeLeft, .landscapeRight:
                texW = CGFloat(texture.height)
                texH = CGFloat(texture.width)
            }
            if texW > 0, texH > 0 {
                let viewAspect = bounds.width / bounds.height
                let texAspect = texW / texH
                if texAspect > viewAspect {
                    let h = bounds.width / texAspect
                    contentRect = NSRect(x: 0, y: (bounds.height - h) * 0.5, width: bounds.width, height: h)
                } else {
                    let w = bounds.height * texAspect
                    contentRect = NSRect(x: (bounds.width - w) * 0.5, y: 0, width: w, height: bounds.height)
                }
            }
        }
        guard contentRect.width > 0, contentRect.height > 0 else { return nil }
        let normX = min(1.0, max(0.0, Double((local.x - contentRect.minX) / contentRect.width)))
        let normY = min(1.0, max(0.0, 1.0 - Double((local.y - contentRect.minY) / contentRect.height)))
        return (normX, normY)
    }
}
