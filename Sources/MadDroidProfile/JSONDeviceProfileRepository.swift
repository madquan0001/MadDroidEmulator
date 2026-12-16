import Foundation
import MadDroidDomain

public final class JSONDeviceProfileRepository: DeviceProfileRepository {
    private let bundle: Bundle
    private let customProfilesDirectory: URL?
    private let validator: DeviceProfileValidator

    public convenience init(
        customProfilesDirectory: URL? = nil,
        validator: DeviceProfileValidator = DeviceProfileValidator()
    ) {
        let resolved = ResourceBundleLocator().resolveBundle(
            named: "MadDroidEmulator_MadDroidProfile",
            fallbackModuleBundle: .module
        )
        self.init(bundle: resolved, customProfilesDirectory: customProfilesDirectory, validator: validator)
    }

    public init(
        bundle: Bundle,
        customProfilesDirectory: URL? = nil,
        validator: DeviceProfileValidator = DeviceProfileValidator()
    ) {
        self.bundle = bundle
        self.customProfilesDirectory = customProfilesDirectory
        self.validator = validator
    }

    public func loadAllProfiles() throws -> [DeviceProfile] {
        var jsonFiles: [URL] = []

        if let bundledFiles = bundle.urls(forResourcesWithExtension: "json", subdirectory: "Resources") {
            jsonFiles.append(contentsOf: bundledFiles)
        } else {
            throw MadDroidError.missingRequiredDirectory(
                directoryName: "MadDroidProfile/Resources",
                expectedPath: bundle.bundlePath
            )
        }

        if let customDirectory = customProfilesDirectory,
           FileManager.default.fileExists(atPath: customDirectory.path) {
            let entries: [URL]
            do {
                entries = try FileManager.default.contentsOfDirectory(
                    at: customDirectory,
                    includingPropertiesForKeys: nil,
                    options: [.skipsHiddenFiles]
                )
            } catch {
                throw MadDroidError.ioFailure(
                    path: customDirectory.path,
                    operation: "list_custom_profiles",
                    reason: error.localizedDescription
                )
            }
            jsonFiles.append(contentsOf: entries.filter { $0.pathExtension == "json" })
        }

        let decoder = JSONDecoder()
        var profiles: [DeviceProfile] = []
        var seenIDs: Set<String> = []

        for fileURL in jsonFiles.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            let data: Data
            do {
                data = try Data(contentsOf: fileURL)
            } catch {
                throw MadDroidError.ioFailure(
                    path: fileURL.path,
                    operation: "read_profile",
                    reason: error.localizedDescription
                )
            }

            let profile: DeviceProfile
            do {
                profile = try decoder.decode(DeviceProfile.self, from: data)
            } catch {
                throw MadDroidError.decodingFailure(
                    typeName: "DeviceProfile(\(fileURL.lastPathComponent))",
                    reason: error.localizedDescription
                )
            }

            try validator.validate(profile)

            if seenIDs.contains(profile.id) {
                throw MadDroidError.duplicateProfileIdentifier(profileID: profile.id)
            }
            seenIDs.insert(profile.id)
            profiles.append(profile)
        }

        return profiles.sorted { $0.marketingName < $1.marketingName }
    }

    public func loadProfile(byID profileID: String) throws -> DeviceProfile {
        let all = try loadAllProfiles()
        guard let found = all.first(where: { $0.id == profileID }) else {
            throw MadDroidError.profileNotFound(profileID: profileID)
        }
        return found
    }

    public func profiles(for manufacturer: DeviceManufacturer) throws -> [DeviceProfile] {
        try loadAllProfiles().filter { $0.manufacturer == manufacturer }
    }
}
