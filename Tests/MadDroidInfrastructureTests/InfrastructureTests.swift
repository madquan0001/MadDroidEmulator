import Foundation
import MadDroidDomain
import MadDroidInfrastructure
import MadDroidProfile
import Testing

@Suite("MadDroidInfrastructure Integration")
struct InfrastructureTests {
    @Test("HostEnvironmentResolver verifies real macOS Android SDK, emulator, adb, qemu-img, and NDK")
    func hostEnvironmentResolution() throws {
        let env = try HostEnvironmentResolver().resolve()
        #expect(FileManager.default.isExecutableFile(atPath: env.emulatorExecutable.path))
        #expect(FileManager.default.isExecutableFile(atPath: env.adbExecutable.path))
        #expect(FileManager.default.isExecutableFile(atPath: env.qemuImgExecutable.path))
        #expect(FileManager.default.fileExists(atPath: env.systemImageDirectory(for: .android12API31).path))
    }

    @Test("MadDroidBundleStore creates, clones with fresh hardware identity, generates AVD INI, and deletes cleanly")
    func bundleLifecycleAndAVDIni() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("maddroid_store_test_\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let env = try HostEnvironmentResolver().resolve(storageRootOverride: tempRoot)
        let store = try MadDroidBundleStore(storageRoot: tempRoot)
        let repo = JSONDeviceProfileRepository()
        let s24 = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")
        let factory = DeviceIdentityFactory()

        let request = VirtualMachineCreateRequest(
            name: "S24 Ultra Primary",
            profile: s24,
            apiLevel: .android12API31,
            backend: .aospHeadlessHVF,
            graphicsMode: .hostMetal,
            stealthLevel: .paranoidKernel,
            cpuCoreCount: 4,
            ramMegabytes: 6144,
            maxFPS: 120,
            keyboxXMLPath: nil
        )

        let id1 = try factory.generateIdentity(for: s24)
        let vm1 = try store.create(request: request, identity: id1)
        #expect(vm1.config.ports.consolePort == 5554)

        // Duplicate name must fail fast
        #expect(throws: MadDroidError.virtualMachineAlreadyExists(name: "S24 Ultra Primary")) {
            _ = try store.create(request: request, identity: id1)
        }

        let id2 = try factory.generateIdentity(for: s24)
        let vm2 = try store.clone(sourceVMID: vm1.id, newName: "S24 Ultra Clone", newIdentity: id2)
        #expect(vm2.config.ports.consolePort == 5556)
        #expect(vm2.identity.imei != vm1.identity.imei)
        #expect(vm2.identity.serialNumber != vm1.identity.serialNumber)

        let iniGenerator = AOSPConfigIniGenerator()
        let (avdRoot, avdName) = try iniGenerator.writeAVDConfiguration(
            instance: vm1,
            profile: s24,
            hostEnvironment: env
        )
        let configIniURL = avdRoot.appendingPathComponent("\(avdName).avd/config.ini")
        let configText = try String(contentsOf: configIniURL, encoding: .utf8)
        #expect(configText.contains("hw.lcd.width=1440"))
        #expect(configText.contains("hw.lcd.height=3120"))
        #expect(configText.contains("hw.lcd.density=505"))
        #expect(configText.contains("hw.device.name=SM-S928B"))
        #expect(configText.contains("hw.gsmModem=yes"))
        #expect(!avdRoot.path.contains(" "))

        // Verify ModemSimulatorConfigurator writes customized ICCID/IMSI/Viettel XML directly
        let innerAvdDir = avdRoot.appendingPathComponent("\(avdName).avd", isDirectory: true)
        try ModemSimulatorConfigurator().configureModemSimulator(
            avdInnerDirectory: innerAvdDir,
            systemImageDirectory: env.systemImageDirectory(for: .android12API31),
            identity: id1
        )
        let sim0URL = innerAvdDir.appendingPathComponent("modem_simulator/iccprofile_for_sim0.xml")
        let sim0XML = try String(contentsOf: sim0URL, encoding: .utf8)
        #expect(sim0XML.contains("<CCID>\(id1.iccid)</CCID>"))
        #expect(sim0XML.contains("<CIMI>\(id1.imsi)</CIMI>"))

        let operatorURL = innerAvdDir.appendingPathComponent("modem_simulator/etc/modem_simulator/files/numeric_operator.xml")
        let operatorXML = try String(contentsOf: operatorURL, encoding: .utf8)
        #expect(operatorXML.contains("Viettel=VIETTEL"))

        try store.delete(vmID: vm2.id)
        try store.delete(vmID: vm1.id)
        #expect(try store.listAll().isEmpty)
    }

    @Test("QCow2DiskManager creates real qcow2 base disk and Copy-on-Write clone via qemu-img")
    func qcow2RealExecution() async throws {
        let env = try HostEnvironmentResolver().resolve()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("maddroid_qcow2_test_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let manager = QCow2DiskManager(
            qemuImgExecutable: env.qemuImgExecutable,
            executor: FoundationProcessExecutor()
        )
        let baseURL = tempDir.appendingPathComponent("base.qcow2")
        let cloneURL = tempDir.appendingPathComponent("clone.qcow2")

        try await manager.createEmptyDisk(at: baseURL, sizeGigabytes: 1)
        try await manager.createCopyOnWriteClone(backingFileURL: baseURL, destinationURL: cloneURL)

        #expect(FileManager.default.fileExists(atPath: baseURL.path))
        #expect(FileManager.default.fileExists(atPath: cloneURL.path))
    }
}
