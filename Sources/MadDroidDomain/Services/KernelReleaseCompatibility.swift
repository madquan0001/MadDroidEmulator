import Foundation

/// Aligns spoofed GKI kernel release strings (`<major>.<minor>.<patch>-android<N>-<KMI>-...`)
/// with the guest OS `libvintf` Framework Compatibility Matrix (FCM) so
/// `VintfObject.verifyWithoutAvb()` succeeds with zero warning dialogs on every supported API level.
public struct KernelReleaseCompatibility: Sendable {
    public static func effectiveUTSRelease(
        profileRelease: String,
        apiLevel: AndroidAPILevel
    ) -> String {
        switch apiLevel {
        case .android14API34, .android16API361:
            return profileRelease
        case .android12API31:
            return alignForAndroid12FCM6(profileRelease: profileRelease)
        }
    }

    public static func effectiveVersionString(
        profileRelease: String,
        profileVersionString: String,
        apiLevel: AndroidAPILevel
    ) -> String {
        let effectiveRelease = effectiveUTSRelease(profileRelease: profileRelease, apiLevel: apiLevel)
        guard effectiveRelease != profileRelease else {
            return profileVersionString
        }
        return profileVersionString.replacingOccurrences(of: profileRelease, with: effectiveRelease)
    }

    private static func alignForAndroid12FCM6(profileRelease: String) -> String {
        let marker = "-android"
        guard let markerRange = profileRelease.range(of: marker) else {
            return profileRelease
        }

        let versionPart = String(profileRelease[..<markerRange.lowerBound])
        let versionComponents = versionPart.split(separator: ".").compactMap { Int($0) }
        guard versionComponents.count >= 2 else {
            return profileRelease
        }
        let major = versionComponents[0]
        let minor = versionComponents[1]

        // Parse android major release after "-android"
        var androidEnd = markerRange.upperBound
        while androidEnd < profileRelease.endIndex
                && profileRelease[androidEnd].isASCII
                && profileRelease[androidEnd].isNumber {
            androidEnd = profileRelease.index(after: androidEnd)
        }
        guard androidEnd > markerRange.upperBound,
              androidEnd < profileRelease.endIndex,
              profileRelease[androidEnd] == "-",
              let androidMajor = Int(profileRelease[markerRange.upperBound..<androidEnd]) else {
            return profileRelease
        }

        // Parse KMI generation after "-android<N>-"
        let kmiStart = profileRelease.index(after: androidEnd)
        var kmiEnd = kmiStart
        while kmiEnd < profileRelease.endIndex
                && profileRelease[kmiEnd].isASCII
                && profileRelease[kmiEnd].isNumber {
            kmiEnd = profileRelease.index(after: kmiEnd)
        }

        let needsFCM6Clamp = (major > 5) || (major == 5 && minor > 10) || (androidMajor > 12)
        guard needsFCM6Clamp else {
            return profileRelease
        }

        let tailSuffix = String(profileRelease[kmiEnd...])
        return "5.10.198-android12-9\(tailSuffix)"
    }
}
