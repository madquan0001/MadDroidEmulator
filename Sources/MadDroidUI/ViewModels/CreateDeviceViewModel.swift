import Foundation
import MadDroidDomain
import Observation

@MainActor
@Observable
public final class CreateDeviceViewModel {
    public var name: String
    public var selectedManufacturer: DeviceManufacturer
    public var selectedProfileID: String
    public var selectedAPILevel: AndroidAPILevel
    public var selectedBackend: HypervisorBackendKind
    public var selectedStealthLevel: StealthLevel
    public var selectedGraphicsMode: GraphicsMode
    public var keyboxXMLPath: String
    public var cpuCoreCount: Int
    public var ramMegabytes: Int
    public var maxFPS: Int

    public let allProfiles: [DeviceProfile]

    public var filteredProfiles: [DeviceProfile] {
        allProfiles.filter { $0.manufacturer == selectedManufacturer }
    }

    public init(profiles: [DeviceProfile]) throws {
        guard let firstProfile = profiles.first else {
            throw MadDroidError.profileNotFound(profileID: "initial")
        }
        self.allProfiles = profiles
        self.selectedManufacturer = firstProfile.manufacturer
        self.selectedProfileID = firstProfile.id
        self.name = firstProfile.marketingName
        self.selectedAPILevel = .android12API31
        self.selectedBackend = .aospHeadlessHVF
        self.selectedStealthLevel = .paranoidKernel
        self.selectedGraphicsMode = .hostMetal
        self.keyboxXMLPath = ""
        self.cpuCoreCount = firstProfile.soc.totalCoreCount
        self.ramMegabytes = min(firstProfile.ramMegabytes, 16384)
        self.maxFPS = firstProfile.display.refreshRateHz
    }

    public func manufacturerDidChange(_ manufacturer: DeviceManufacturer) {
        selectedManufacturer = manufacturer
        if let first = filteredProfiles.first {
            selectProfile(first)
        }
    }

    public func selectProfile(_ profile: DeviceProfile) {
        selectedProfileID = profile.id
        name = profile.marketingName
        cpuCoreCount = profile.soc.totalCoreCount
        ramMegabytes = min(profile.ramMegabytes, 16384)
        maxFPS = profile.display.refreshRateHz
    }

    public func buildRequest() throws -> VirtualMachineCreateRequest {
        guard let profile = allProfiles.first(where: { $0.id == selectedProfileID }) else {
            throw MadDroidError.profileNotFound(profileID: selectedProfileID)
        }
        let trimmedKeybox = keyboxXMLPath.trimmingCharacters(in: .whitespacesAndNewlines)
        return VirtualMachineCreateRequest(
            name: name,
            profile: profile,
            apiLevel: selectedAPILevel,
            backend: selectedBackend,
            graphicsMode: selectedGraphicsMode,
            stealthLevel: selectedStealthLevel,
            cpuCoreCount: cpuCoreCount,
            ramMegabytes: ramMegabytes,
            maxFPS: maxFPS,
            keyboxXMLPath: trimmedKeybox.isEmpty ? nil : trimmedKeybox
        )
    }
}
