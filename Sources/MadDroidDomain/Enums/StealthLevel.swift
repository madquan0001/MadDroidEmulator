public enum StealthLevel: String, Codable, Sendable, CaseIterable, Hashable {
    case standard
    case deepHardware = "deep_hardware"
    case paranoidKernel = "paranoid_kernel"
}
