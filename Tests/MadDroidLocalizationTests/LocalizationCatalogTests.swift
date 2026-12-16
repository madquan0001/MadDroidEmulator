import MadDroidDomain
import MadDroidLocalization
import Testing

@Suite("MadDroidLocalization Strict i18n")
struct LocalizationCatalogTests {
    @Test("All supported languages contain 100% of LocalizationKey cases without missing or unexpected entries")
    func allLanguagesComplete() throws {
        for language in SupportedLanguage.allCases {
            let catalog = try LocalizationCatalog(language: language)
            for key in LocalizationKey.allCases {
                let value = try catalog.text(for: key)
                #expect(!value.isEmpty)
            }
        }
    }

    @Test("LocalizationService switches languages and formats arguments strictly")
    func languageSwitchAndFormatting() throws {
        let service = try LocalizationService(initialLanguage: .vietnamese)
        let viTitle = try service.text(for: .createTitle)
        #expect(viTitle.contains("Android"))

        try service.setLanguage(.english)
        let enTitle = try service.text(for: .createTitle)
        #expect(enTitle == "Create Hardware-Fidelity Android Device")

        try service.setLanguage(.japanese)
        let jaTitle = try service.text(for: .createTitle)
        #expect(jaTitle.contains("Android"))

        let formatted = try service.text(
            for: .auditScoreFormat,
            arguments: ["score": "98.5"]
        )
        #expect(formatted.contains("98.5"))
    }

    @Test("Missing placeholder argument fails fast without silent fallback")
    func missingArgumentThrows() throws {
        let service = try LocalizationService(initialLanguage: .english)
        #expect(throws: MadDroidError.missingLocalizationArgument(key: LocalizationKey.auditScoreFormat.rawValue, placeholder: "{score}")) {
            _ = try service.text(for: .auditScoreFormat, arguments: [:])
        }
    }

    @Test("Unknown string key fails fast without silent fallback")
    func unknownKeyThrows() throws {
        let service = try LocalizationService(initialLanguage: .english)
        #expect(throws: MadDroidError.missingLocalizationKey(key: "nonexistent.key", language: .english)) {
            _ = try service.text(for: "nonexistent.key")
        }
    }
}
