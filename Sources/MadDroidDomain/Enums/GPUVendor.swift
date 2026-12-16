public enum GPUVendor: String, Codable, Sendable, CaseIterable, Hashable {
    case qualcommAdreno = "Qualcomm"
    case armMali = "ARM"
    case samsungXclipse = "Samsung"

    public var expectedVulkanVendorID: UInt32 {
        switch self {
        case .qualcommAdreno:
            return 0x5143
        case .armMali:
            return 0x13B5
        case .samsungXclipse:
            return 0x144D
        }
    }
}
