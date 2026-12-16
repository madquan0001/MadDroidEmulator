public enum SupportedLanguage: String, Codable, Sendable, CaseIterable, Hashable, Identifiable {
    case vietnamese = "vi"
    case english = "en"
    case japanese = "ja"

    public var id: String { rawValue }

    public var nativeDisplayName: String {
        switch self {
        case .vietnamese:
            return "Tiếng Việt"
        case .english:
            return "English"
        case .japanese:
            return "日本語"
        }
    }

    public var catalogFileName: String {
        "\(rawValue).json"
    }
}
