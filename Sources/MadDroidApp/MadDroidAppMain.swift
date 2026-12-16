import Foundation
import MadDroidDomain
import MadDroidInfrastructure
import MadDroidKernel
import MadDroidLocalization
import MadDroidProfile
import MadDroidStealth
import MadDroidUI
import SwiftUI

@main
struct MadDroidEmuApp: App {
    private let managerViewModel: ManagerViewModel

    init() {
        do {
            let localization = try LocalizationService(initialLanguage: .vietnamese)
            let environment = try HostEnvironmentResolver().resolve()
            let executor = FoundationProcessExecutor()
            let guestBridge = ADBGuestBridge(adbExecutable: environment.adbExecutable, executor: executor)
            let profileRepository = JSONDeviceProfileRepository()
            let vmStore = try MadDroidBundleStore(storageRoot: environment.storageRoot)
            let stealthDeployer = GuestStealthDeployer(hostEnvironment: environment, guestBridge: guestBridge)
            let telemetrySimulator = LiveSensorBatterySimulator()
            let kernelComposer = KernelArtifactComposer(hostEnvironment: environment, executor: executor)
            let diskManager = QCow2DiskManager(qemuImgExecutable: environment.qemuImgExecutable, executor: executor)
            let aospEngine = AOSPHeadlessHypervisorEngine(
                hostEnvironment: environment,
                guestBridge: guestBridge,
                stealthInjector: stealthDeployer,
                telemetrySimulator: telemetrySimulator,
                kernelBuilder: kernelComposer
            )
            let customQemuEngine = CustomQemuHVFEngine(
                hostEnvironment: environment,
                kernelBuilder: kernelComposer,
                diskManager: diskManager
            )
            let router = HypervisorEngineRouter(
                aospEngine: aospEngine,
                customQemuEngine: customQemuEngine
            )
            let auditor = DeviceFidelityAuditor(hostEnvironment: environment, guestBridge: guestBridge)

            self.managerViewModel = ManagerViewModel(
                localization: localization,
                profileRepository: profileRepository,
                vmStore: vmStore,
                hypervisor: router,
                kernelBuilder: kernelComposer,
                guestBridge: guestBridge,
                telemetrySimulator: telemetrySimulator,
                auditor: auditor
            )
        } catch {
            fatalError("MadDroidEmu failed fail-fast bootstrap: \(error)")
        }
    }

    var body: some Scene {
        WindowGroup {
            ManagerRootView(viewModel: managerViewModel)
        }
        .windowResizability(.contentMinSize)
    }
}
