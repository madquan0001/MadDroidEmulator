public enum HypervisorBackendKind: String, Codable, Sendable, CaseIterable, Hashable {
    case aospHeadlessHVF = "aosp_headless_hvf"
    case customQemuHVF = "custom_qemu_hvf"
}
