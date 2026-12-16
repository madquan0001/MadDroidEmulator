import MadDroidDomain
import MadDroidLocalization
import SwiftUI

public struct LanguagePickerView: View {
    public let localization: LocalizationService
    public let onError: (String) -> Void

    public init(localization: LocalizationService, onError: @escaping (String) -> Void) {
        self.localization = localization
        self.onError = onError
    }

    public var body: some View {
        Picker(localization.require(.languageLabel), selection: Binding(
            get: { localization.currentLanguage },
            set: { newLanguage in
                do {
                    try localization.setLanguage(newLanguage)
                } catch {
                    onError(String(describing: error))
                }
            }
        )) {
            ForEach(SupportedLanguage.allCases) { lang in
                Text(lang.nativeDisplayName).tag(lang)
            }
        }
        .pickerStyle(.menu)
        .frame(width: 170)
    }
}
