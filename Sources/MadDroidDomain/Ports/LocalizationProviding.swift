public protocol LocalizationProviding: Sendable {
    var currentLanguage: SupportedLanguage { get }
    func text(for key: String) throws -> String
    func text(for key: String, arguments: [String: String]) throws -> String
}
