import Foundation
import MadDroidDomain
import Observation

@Observable
public final class LocalizationService: LocalizationProviding, @unchecked Sendable {
    private let lock = NSLock()
    private let catalogs: [SupportedLanguage: LocalizationCatalog]
    public private(set) var currentLanguage: SupportedLanguage

    public convenience init(initialLanguage: SupportedLanguage) throws {
        let resolved = ResourceBundleLocator().resolveBundle(
            named: "MadDroidEmulator_MadDroidLocalization",
            fallbackModuleBundle: .module
        )
        try self.init(initialLanguage: initialLanguage, bundle: resolved)
    }

    public init(initialLanguage: SupportedLanguage, bundle: Bundle) throws {
        var loaded: [SupportedLanguage: LocalizationCatalog] = [:]
        for language in SupportedLanguage.allCases {
            loaded[language] = try LocalizationCatalog(language: language, bundle: bundle)
        }
        self.catalogs = loaded
        self.currentLanguage = initialLanguage
    }

    public func setLanguage(_ language: SupportedLanguage) throws {
        lock.lock()
        defer { lock.unlock() }
        guard catalogs[language] != nil else {
            throw MadDroidError.missingLocalizationCatalog(language: language)
        }
        currentLanguage = language
    }

    public func text(for key: LocalizationKey) throws -> String {
        lock.lock()
        let activeLanguage = currentLanguage
        lock.unlock()
        guard let catalog = catalogs[activeLanguage] else {
            throw MadDroidError.missingLocalizationCatalog(language: activeLanguage)
        }
        return try catalog.text(for: key)
    }

    public func text(for key: LocalizationKey, arguments: [String: String]) throws -> String {
        lock.lock()
        let activeLanguage = currentLanguage
        lock.unlock()
        guard let catalog = catalogs[activeLanguage] else {
            throw MadDroidError.missingLocalizationCatalog(language: activeLanguage)
        }
        return try catalog.text(for: key, arguments: arguments)
    }

    public func text(for key: String) throws -> String {
        guard let typedKey = LocalizationKey(rawValue: key) else {
            throw MadDroidError.missingLocalizationKey(key: key, language: currentLanguage)
        }
        return try text(for: typedKey)
    }

    public func text(for key: String, arguments: [String: String]) throws -> String {
        guard let typedKey = LocalizationKey(rawValue: key) else {
            throw MadDroidError.missingLocalizationKey(key: key, language: currentLanguage)
        }
        return try text(for: typedKey, arguments: arguments)
    }
}
