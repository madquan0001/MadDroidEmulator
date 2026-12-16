import MadDroidDomain

public struct SystemFeaturesXMLBuilder: Sendable {
    public init() {}

    public func buildXML(for features: [String]) -> String {
        var lines: [String] = [
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
            "<permissions>"
        ]
        for feature in features.sorted() {
            let escaped = feature
                .replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "\"", with: "&quot;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
            lines.append("    <feature name=\"\(escaped)\" />")
        }
        lines.append("</permissions>")
        lines.append("")
        return lines.joined(separator: "\n")
    }
}
