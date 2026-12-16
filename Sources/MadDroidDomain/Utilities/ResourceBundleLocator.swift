import Foundation

public struct ResourceBundleLocator: Sendable {
    public init() {}

    public func resolveBundle(named bundleName: String, fallbackModuleBundle: Bundle) -> Bundle {
        if let resourcesURL = Bundle.main.resourceURL {
            let candidate = resourcesURL.appendingPathComponent("\(bundleName).bundle", isDirectory: true)
            if let loaded = Bundle(url: candidate) {
                return loaded
            }
        }
        return fallbackModuleBundle
    }
}
