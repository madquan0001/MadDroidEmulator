import Foundation
import MadDroidDomain
import MadDroidLocalization
import MadDroidProfile
import Observation

@MainActor
@Observable
public final class ManagerViewModel {
    public private(set) var instances: [VirtualMachineInstance] = []
    public private(set) var profiles: [DeviceProfile] = []
    public var activeAuditReport: AuditReport?
    public var activeDeviceWindow: VirtualMachineInstance?
    public var statusMessage: String?
    public var errorMessage: String?
    public var isCreateSheetPresented: Bool = false

    public let localization: LocalizationService
    public let guestBridge: GuestBridge
    public let telemetrySimulator: TelemetrySimulating
    public let auditor: DeviceAuditing

    private let profileRepository: DeviceProfileRepository
    private let vmStore: VirtualMachineStore
    private let hypervisor: HypervisorEngine
    private let kernelBuilder: KernelBootArtifactBuilding
    private let identityFactory: DeviceIdentityFactory

    public init(
        localization: LocalizationService,
        profileRepository: DeviceProfileRepository,
        vmStore: VirtualMachineStore,
        hypervisor: HypervisorEngine,
        kernelBuilder: KernelBootArtifactBuilding,
        guestBridge: GuestBridge,
        telemetrySimulator: TelemetrySimulating,
        auditor: DeviceAuditing,
        identityFactory: DeviceIdentityFactory = DeviceIdentityFactory()
    ) {
        self.localization = localization
        self.profileRepository = profileRepository
        self.vmStore = vmStore
        self.hypervisor = hypervisor
        self.kernelBuilder = kernelBuilder
        self.guestBridge = guestBridge
        self.telemetrySimulator = telemetrySimulator
        self.auditor = auditor
        self.identityFactory = identityFactory
    }

    public func reload() async {
        do {
            profiles = try profileRepository.loadAllProfiles()
            var loaded = try vmStore.listAll()
            for index in loaded.indices {
                loaded[index].state = try await hypervisor.status(for: loaded[index])
            }
            instances = loaded
            errorMessage = nil
        } catch {
            errorMessage = String(describing: error)
        }
    }

    public func createDevice(request: VirtualMachineCreateRequest) async {
        do {
            let identity = try identityFactory.generateIdentity(for: request.profile)
            let created = try vmStore.create(request: request, identity: identity)
            instances.append(created)
            isCreateSheetPresented = false
            errorMessage = nil
        } catch {
            errorMessage = String(describing: error)
        }
    }

    public func start(instance: VirtualMachineInstance) async {
        do {
            let profile = try profileRepository.loadProfile(byID: instance.config.profileID)
            let running = try await hypervisor.start(instance: instance, profile: profile)
            replaceInstance(running)
            activeDeviceWindow = running
            errorMessage = nil
        } catch {
            errorMessage = String(describing: error)
        }
    }

    public func stop(instance: VirtualMachineInstance) async {
        do {
            let stopped = try await hypervisor.stop(instance: instance)
            replaceInstance(stopped)
            if activeDeviceWindow?.id == stopped.id {
                activeDeviceWindow = nil
            }
            errorMessage = nil
        } catch {
            errorMessage = String(describing: error)
        }
    }

    public func clone(instance: VirtualMachineInstance) async {
        do {
            let profile = try profileRepository.loadProfile(byID: instance.config.profileID)
            let freshIdentity = try identityFactory.generateIdentity(for: profile)
            let suffix = String(UUID().uuidString.prefix(4))
            let cloned = try vmStore.clone(
                sourceVMID: instance.id,
                newName: "\(instance.config.name)-\(suffix)",
                newIdentity: freshIdentity
            )
            instances.append(cloned)
            errorMessage = nil
        } catch {
            errorMessage = String(describing: error)
        }
    }

    public func delete(instance: VirtualMachineInstance) async {
        do {
            if instance.state == .running || instance.state == .booting {
                _ = try await hypervisor.stop(instance: instance)
            }
            try vmStore.delete(vmID: instance.id)
            instances.removeAll { $0.id == instance.id }
            errorMessage = nil
        } catch {
            errorMessage = String(describing: error)
        }
    }

    public func runAudit(for instance: VirtualMachineInstance) async {
        do {
            let profile = try profileRepository.loadProfile(byID: instance.config.profileID)
            activeAuditReport = try await auditor.runAudit(instance: instance, profile: profile)
            errorMessage = nil
        } catch {
            errorMessage = String(describing: error)
        }
    }

    public func buildKernelArtifacts(for instance: VirtualMachineInstance) async {
        do {
            let profile = try profileRepository.loadProfile(byID: instance.config.profileID)
            let bundle = try await kernelBuilder.buildBootArtifacts(instance: instance, profile: profile)
            statusMessage = try localization.text(for: .cliKernelBuiltFormat, arguments: [
                "name": instance.config.name,
                "kernelSHA": String(bundle.manifest.kernelImageSHA256.prefix(12)),
                "ramdiskSHA": String(bundle.manifest.stealthRamdiskSHA256.prefix(12)),
                "dtbSHA": String(bundle.manifest.deviceTreeBlobSHA256.prefix(12))
            ])
            errorMessage = nil
        } catch {
            errorMessage = String(describing: error)
        }
    }

    public func profile(for profileID: String) throws -> DeviceProfile {
        guard let found = profiles.first(where: { $0.id == profileID }) else {
            throw MadDroidError.profileNotFound(profileID: profileID)
        }
        return found
    }

    private func replaceInstance(_ updated: VirtualMachineInstance) {
        if let index = instances.firstIndex(where: { $0.id == updated.id }) {
            instances[index] = updated
        }
    }
}
