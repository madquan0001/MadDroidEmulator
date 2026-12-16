public enum GraphicsMode: String, Codable, Sendable, CaseIterable, Hashable {
    case hostMetal = "host"
    case angleMetal = "angle_indirect"
    case vulkanHost = "vulkan"
}
