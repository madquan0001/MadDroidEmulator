public enum KeymapActionKind: String, Codable, Sendable, CaseIterable, Hashable {
    case tap
    case dpadWASD = "dpad_wasd"
    case mouseAim = "mouse_aim"
    case fire
    case swipe
    case macro
    case pinchZoom = "pinch_zoom"
}
