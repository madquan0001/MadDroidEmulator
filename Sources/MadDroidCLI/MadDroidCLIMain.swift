import Foundation
import MadDroidDomain
import MadDroidInfrastructure
import MadDroidKernel
import MadDroidLocalization
import MadDroidProfile
import MadDroidStealth

@main
struct MadDroidCLIMain {
    static func main() async {
        let parser = CLIArgumentParser()
        do {
            let invocation = try parser.parse(arguments: CommandLine.arguments)
            let localization = try LocalizationService(initialLanguage: invocation.language)
            let profileRepository = JSONDeviceProfileRepository()
            let env = try HostEnvironmentResolver().resolve()
            let executor = FoundationProcessExecutor()
            let bridge = ADBGuestBridge(adbExecutable: env.adbExecutable, executor: executor)
            let store = try MadDroidBundleStore(storageRoot: env.storageRoot)
            let deployer = GuestStealthDeployer(hostEnvironment: env, guestBridge: bridge)
            let simulator = LiveSensorBatterySimulator()
            let kernelComposer = KernelArtifactComposer(hostEnvironment: env, executor: executor)
            let diskManager = QCow2DiskManager(qemuImgExecutable: env.qemuImgExecutable, executor: executor)
            let aospEngine = AOSPHeadlessHypervisorEngine(
                hostEnvironment: env,
                guestBridge: bridge,
                stealthInjector: deployer,
                telemetrySimulator: simulator,
                kernelBuilder: kernelComposer
            )
            let customQemuEngine = CustomQemuHVFEngine(
                hostEnvironment: env,
                kernelBuilder: kernelComposer,
                diskManager: diskManager
            )
            let router = HypervisorEngineRouter(
                aospEngine: aospEngine,
                customQemuEngine: customQemuEngine
            )
            let auditor = DeviceFidelityAuditor(hostEnvironment: env, guestBridge: bridge)
            let runner = CLIRunner(
                localization: localization,
                profileRepository: profileRepository,
                vmStore: store,
                hypervisor: router,
                kernelBuilder: kernelComposer,
                guestBridge: bridge,
                auditor: auditor
            )
            try await runner.execute(invocation.command)
        } catch {
            fputs("FATAL: \(error)\n", stderr)
            exit(1)
        }
    }
}
