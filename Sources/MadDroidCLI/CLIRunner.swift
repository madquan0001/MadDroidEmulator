import Foundation
import MadDroidDomain
import MadDroidInfrastructure
import MadDroidLocalization
import MadDroidProfile
import MadDroidStealth

public struct CLIRunner: Sendable {
    private let localization: LocalizationService
    private let profileRepository: DeviceProfileRepository
    private let vmStore: VirtualMachineStore
    private let hypervisor: HypervisorEngine
    private let kernelBuilder: KernelBootArtifactBuilding
    private let guestBridge: GuestBridge
    private let auditor: DeviceAuditing
    private let identityFactory: DeviceIdentityFactory

    public init(
        localization: LocalizationService,
        profileRepository: DeviceProfileRepository,
        vmStore: VirtualMachineStore,
        hypervisor: HypervisorEngine,
        kernelBuilder: KernelBootArtifactBuilding,
        guestBridge: GuestBridge,
        auditor: DeviceAuditing,
        identityFactory: DeviceIdentityFactory = DeviceIdentityFactory()
    ) {
        self.localization = localization
        self.profileRepository = profileRepository
        self.vmStore = vmStore
        self.hypervisor = hypervisor
        self.kernelBuilder = kernelBuilder
        self.guestBridge = guestBridge
        self.auditor = auditor
        self.identityFactory = identityFactory
    }

    public func execute(_ command: CLICommand) async throws {
        switch command {
        case .help:
            print(try localization.text(for: .cliHeader))
            print(try localization.text(for: .cliUsage))

        case let .listProfiles(manufacturer):
            let profiles: [DeviceProfile]
            if let manufacturer {
                profiles = try profileRepository.profiles(for: manufacturer)
            } else {
                profiles = try profileRepository.loadAllProfiles()
            }
            for profile in profiles {
                let row = try localization.text(for: .cliProfileRowFormat, arguments: [
                    "id": profile.id,
                    "manufacturer": profile.manufacturer.rawValue,
                    "marketingName": profile.marketingName,
                    "modelCode": profile.modelCode,
                    "soc": profile.soc.marketingName,
                    "gpu": profile.gpu.glRenderer,
                    "width": String(profile.display.widthPixels),
                    "height": String(profile.display.heightPixels),
                    "dpi": String(profile.display.densityDPI)
                ])
                print(row)
            }

        case .listVMs:
            let instances = try vmStore.listAll()
            for instance in instances {
                let row = try localization.text(for: .cliVMRowFormat, arguments: [
                    "id": instance.id.uuidString,
                    "name": instance.config.name,
                    "profileID": instance.config.profileID,
                    "state": instance.state.rawValue,
                    "imei": instance.identity.imei,
                    "consolePort": String(instance.config.ports.consolePort)
                ])
                print(row)
            }

        case let .createVM(name, profileID, apiLevel, backend, stealthLevel, graphicsMode, cpuCores, ramMB, maxFPS, keyboxXMLPath):
            let profile = try profileRepository.loadProfile(byID: profileID)
            let identity = try identityFactory.generateIdentity(for: profile)
            let request = VirtualMachineCreateRequest(
                name: name,
                profile: profile,
                apiLevel: apiLevel,
                backend: backend,
                graphicsMode: graphicsMode,
                stealthLevel: stealthLevel,
                cpuCoreCount: cpuCores,
                ramMegabytes: ramMB,
                maxFPS: maxFPS,
                keyboxXMLPath: keyboxXMLPath
            )
            let created = try vmStore.create(request: request, identity: identity)
            let message = try localization.text(for: .cliCreatedFormat, arguments: [
                "name": created.config.name,
                "id": created.id.uuidString,
                "profileID": created.config.profileID,
                "imei": created.identity.imei,
                "mac": created.identity.wifiMACAddress,
                "serial": created.identity.serialNumber
            ])
            print(message)

        case let .cloneVM(sourceID, newName):
            let source = try vmStore.load(vmID: sourceID)
            let profile = try profileRepository.loadProfile(byID: source.config.profileID)
            let identity = try identityFactory.generateIdentity(for: profile)
            let cloned = try vmStore.clone(sourceVMID: sourceID, newName: newName, newIdentity: identity)
            let message = try localization.text(for: .cliClonedFormat, arguments: [
                "name": cloned.config.name,
                "id": cloned.id.uuidString,
                "imei": cloned.identity.imei
            ])
            print(message)

        case let .deleteVM(vmID):
            try vmStore.delete(vmID: vmID)
            print(try localization.text(for: .cliDeletedFormat, arguments: ["id": vmID.uuidString]))

        case let .buildKernelArtifacts(vmID):
            let instance = try vmStore.load(vmID: vmID)
            let profile = try profileRepository.loadProfile(byID: instance.config.profileID)
            let bundle = try await kernelBuilder.buildBootArtifacts(instance: instance, profile: profile)
            print(try localization.text(for: .cliKernelBuiltFormat, arguments: [
                "name": instance.config.name,
                "kernelSHA": String(bundle.manifest.kernelImageSHA256.prefix(12)),
                "ramdiskSHA": String(bundle.manifest.stealthRamdiskSHA256.prefix(12)),
                "dtbSHA": String(bundle.manifest.deviceTreeBlobSHA256.prefix(12))
            ]))

        case let .startVM(vmID):
            let instance = try vmStore.load(vmID: vmID)
            let profile = try profileRepository.loadProfile(byID: instance.config.profileID)
            let running = try await hypervisor.start(instance: instance, profile: profile)
            guard let pid = running.processIdentifier else {
                throw MadDroidError.invalidVirtualMachineState(vmID: vmID, expected: .running, actual: running.state)
            }
            print(try localization.text(for: .cliStartedFormat, arguments: [
                "name": running.config.name,
                "pid": String(pid),
                "serial": running.adbSerial
            ]))

        case let .stopVM(vmID):
            let instance = try vmStore.load(vmID: vmID)
            let stopped = try await hypervisor.stop(instance: instance)
            print(try localization.text(for: .cliStoppedFormat, arguments: [
                "name": stopped.config.name,
                "id": stopped.id.uuidString
            ]))

        case let .auditVM(vmID):
            let instance = try vmStore.load(vmID: vmID)
            let profile = try profileRepository.loadProfile(byID: instance.config.profileID)
            let report = try await auditor.runAudit(instance: instance, profile: profile)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            let data = try encoder.encode(report)
            print(String(decoding: data, as: UTF8.self))

        case let .installAPK(vmID, apkPath):
            let instance = try vmStore.load(vmID: vmID)
            try await guestBridge.installAPK(serial: instance.adbSerial, apkURL: URL(fileURLWithPath: apkPath))

        case let .importRealDevice(serial, profileID, manufacturer, tacPrefix, wifiOUI, outputPath):
            let importer = RealDeviceProfileImporter(guestBridge: guestBridge)
            let imported = try await importer.importProfile(
                fromADBSerial: serial,
                targetProfileID: profileID,
                manufacturer: manufacturer,
                tacPrefix: tacPrefix,
                wifiOUI: wifiOUI,
                outputURL: URL(fileURLWithPath: outputPath)
            )
            print(imported.id)

        case let .serveHTTP(port):
            let server = LocalHTTPControlServer(port: port) { [profileRepository, vmStore] request in
                switch (request.method, request.path) {
                case (.get, "/api/v1/health"):
                    return try HTTPResponseMessage.json(["status": "ok"])
                case (.get, "/api/v1/profiles"):
                    let profiles = try profileRepository.loadAllProfiles()
                    return try HTTPResponseMessage.json(profiles)
                case (.get, "/api/v1/vms"):
                    let vms = try vmStore.listAll()
                    return try HTTPResponseMessage.json(vms)
                default:
                    return HTTPResponseMessage(
                        statusCode: 404,
                        statusText: "Not Found",
                        body: Data("{\"error\":\"route_not_found\"}".utf8)
                    )
                }
            }
            try server.start()
            print(try localization.text(for: .cliServerListeningFormat, arguments: ["port": String(port)]))
            try await Task.sleep(nanoseconds: UInt64.max / 2)
        }
    }
}
