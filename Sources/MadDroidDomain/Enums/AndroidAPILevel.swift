public enum AndroidAPILevel: String, Codable, Sendable, CaseIterable, Hashable {
    case android12API31 = "android-31"
    case android14API34 = "android-34"
    case android16API361 = "android-36.1"

    public var sdkInt: Int {
        switch self {
        case .android12API31:
            return 31
        case .android14API34:
            return 34
        case .android16API361:
            return 36
        }
    }

    /// Maximum Android major release number accepted by guest `libvintf` when parsing GKI `uname -r`.
    public var maxVintfAndroidRelease: Int {
        switch self {
        case .android12API31:
            return 12
        case .android14API34:
            return 14
        case .android16API361:
            return 16
        }
    }

    public var systemImageRelativePath: String {
        "system-images/\(rawValue)/google_apis_playstore/arm64-v8a"
    }
}
