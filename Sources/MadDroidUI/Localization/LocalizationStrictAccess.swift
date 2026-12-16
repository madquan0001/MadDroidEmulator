import MadDroidLocalization

public extension LocalizationService {
    func require(_ key: LocalizationKey, arguments: [String: String] = [:]) -> String {
        do {
            if arguments.isEmpty {
                return try text(for: key)
            }
            return try text(for: key, arguments: arguments)
        } catch {
            preconditionFailure("Localization catalog invariant violated for '\(key.rawValue)': \(error)")
        }
    }
}
