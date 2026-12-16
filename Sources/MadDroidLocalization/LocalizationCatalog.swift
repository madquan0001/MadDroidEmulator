import Foundation
import MadDroidDomain

public struct LocalizationCatalog: Sendable, Equatable {
    public let language: SupportedLanguage
    private let entries: [LocalizationKey: String]

    public init(language: SupportedLanguage) throws {
        let resolved = ResourceBundleLocator().resolveBundle(
            named: "MadDroidEmulator_MadDroidLocalization",
            fallbackModuleBundle: .module
        )
        try self.init(language: language, bundle: resolved)
    }

    public init(language: SupportedLanguage, bundle: Bundle) throws {
        guard let url = bundle.url(
            forResource: language.rawValue,
            withExtension: "json",
            subdirectory: "Resources"
        ) else {
            throw MadDroidError.missingLocalizationCatalog(language: language)
        }

        let rawData: Data
        do {
            rawData = try Data(contentsOf: url)
        } catch {
            throw MadDroidError.ioFailure(
                path: url.path,
                operation: "read_localization_catalog",
                reason: error.localizedDescription
            )
        }

        let decodedMap: [String: String]
        do {
            decodedMap = try JSONDecoder().decode([String: String].self, from: rawData)
        } catch {
            throw MadDroidError.invalidLocalizationCatalog(
                language: language,
                reason: error.localizedDescription
            )
        }

        let expectedKeys = Set(LocalizationKey.allCases.map(\.rawValue))
        let actualKeys = Set(decodedMap.keys)

        let unexpectedKeys = actualKeys.subtracting(expectedKeys).sorted()
        if !unexpectedKeys.isEmpty {
            throw MadDroidError.unexpectedLocalizationKeys(keys: unexpectedKeys, language: language)
        }

        var validatedEntries: [LocalizationKey: String] = [:]
        validatedEntries.reserveCapacity(LocalizationKey.allCases.count)

        for key in LocalizationKey.allCases {
            guard let value = decodedMap[key.rawValue], !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw MadDroidError.missingLocalizationKey(key: key.rawValue, language: language)
            }
            validatedEntries[key] = value
        }

        self.language = language
        self.entries = validatedEntries
    }

    public func text(for key: LocalizationKey) throws -> String {
        guard let value = entries[key] else {
            throw MadDroidError.missingLocalizationKey(key: key.rawValue, language: language)
        }
        return value
    }

    public func text(for key: LocalizationKey, arguments: [String: String]) throws -> String {
        var resolved = try text(for: key)
        for (name, value) in arguments {
            let token = "{\(name)}"
            resolved = resolved.replacingOccurrences(of: token, with: value)
        }
        if let openIndex = resolved.firstIndex(of: "{"),
           let closeIndex = resolved[openIndex...].firstIndex(of: "}") {
            let missingPlaceholder = String(resolved[openIndex...closeIndex])
            throw MadDroidError.missingLocalizationArgument(key: key.rawValue, placeholder: missingPlaceholder)
        }
        return resolved
    }
}
