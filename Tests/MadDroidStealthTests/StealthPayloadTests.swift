import Foundation
import MadDroidDomain
import MadDroidProfile
import MadDroidStealth
import Testing

@Suite("MadDroidStealth 7-Layer Payload")
struct StealthPayloadTests {
    @Test("Generates synchronized 6-partition props, 8-core Snapdragon cpuinfo, Adreno 750 GPU JSON, and S-Pen features")
    func s24UltraStealthPayload() throws {
        let repo = JSONDeviceProfileRepository()
        let s24 = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")
        let identity = try DeviceIdentityFactory().generateIdentity(for: s24)

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("maddroid_stealth_test_\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let paths = VirtualMachinePaths(bundleDirectory: tempDir)
        let config = VirtualMachineConfig(
            id: UUID(),
            name: "S24 Ultra Test",
            profileID: s24.id,
            apiLevel: .android12API31,
            backend: .aospHeadlessHVF,
            graphicsMode: .hostMetal,
            stealthLevel: .paranoidKernel,
            cpuCoreCount: 8,
            ramMegabytes: 8192,
            displayWidth: s24.display.widthPixels,
            displayHeight: s24.display.heightPixels,
            displayDPI: s24.display.densityDPI,
            orientation: .portrait,
            maxFPS: 120,
            ports: VirtualMachinePorts(consolePort: 5554, adbPort: 5555, grpcPort: 8554),
            createdAt: Date(),
            keyboxXMLPath: nil
        )
        let instance = VirtualMachineInstance(config: config, identity: identity, paths: paths, state: .stopped, processIdentifier: nil)

        let generator = StealthPayloadGenerator()
        let files = try generator.generatePayload(instance: instance, profile: s24)

        let propsText = try String(contentsOf: files.propsFile, encoding: .utf8)
        #expect(propsText.contains("ro.product.system.model=SM-S928B"))
        #expect(propsText.contains("ro.product.vendor.model=SM-S928B"))
        #expect(propsText.contains("ro.product.product.model=SM-S928B"))
        #expect(propsText.contains("ro.product.odm.model=SM-S928B"))
        #expect(propsText.contains("ro.product.system_ext.model=SM-S928B"))
        #expect(propsText.contains("ro.product.bootimage.model=SM-S928B"))
        #expect(propsText.contains("ro.csc.sales_code=XXV"))
        #expect(propsText.contains("ro.build.version.oneui=60101"))
        #expect(propsText.contains("ro.boot.verifiedbootstate=green"))
        #expect(propsText.contains("ro.kernel.qemu=\n"))
        #expect(!propsText.contains("persist.maddroid."))
        #expect(propsText.contains("gsm.version.ril-impl=Qualcomm RIL 1.0"))

        let cpuInfoText = try String(contentsOf: files.cpuInfoFile, encoding: .utf8)
        #expect(cpuInfoText.contains("processor\t: 7"))
        #expect(cpuInfoText.contains("Qualcomm Technologies, Inc. Pineapple"))
        #expect(!cpuInfoText.contains("0x61"))

        let gpuData = try Data(contentsOf: files.gpuSpoofFile)
        let gpuPayload = try JSONDecoder().decode(GPUSpoofPayload.self, from: gpuData)
        #expect(gpuPayload.glRenderer == "Adreno (TM) 750")
        #expect(gpuPayload.vulkanDeviceName == "Adreno (TM) 750")
        #expect(gpuPayload.vulkanVendorID == 0x5143)

        let featuresXML = try String(contentsOf: files.featuresXMLFile, encoding: .utf8)
        #expect(featuresXML.contains("com.sec.feature.spen_usp"))
        #expect(featuresXML.contains("android.hardware.uwb"))

        #expect(propsText.contains("ro.product.vendor_dlkm.model=SM-S928B"))
        #expect(propsText.contains("ro.build.characteristics=phone"))

        let sensorTSV = try String(contentsOf: files.sensorSpoofFile, encoding: .utf8)
        #expect(sensorTSV.contains("Goldfish 3-axis Accelerometer\tLSM6DSO Accelerometer"))
        #expect(sensorTSV.contains("The Android Open Source Project\tSTMicroelectronics"))

        let telData = try Data(contentsOf: files.telephonySpoofFile)
        let telPayload = try JSONDecoder().decode(TelephonySpoofPayload.self, from: telData)
        #expect(telPayload.imei == identity.imei)
        #expect(telPayload.operatorName == "Viettel")
        #expect(telPayload.operatorNumeric == "45204")
        #expect(telPayload.spnHex.hasPrefix("5669657474656c"))
        #expect(telPayload.spnHex.count == 40)

        // Verify all 5 bundled profiles pass strict in-place sensor ELF slot sizing
        for profile in try repo.loadAllProfiles() {
            let entries = try SensorSpoofConfigBuilder().buildEntries(for: profile)
            #expect(entries.count >= 8)
        }
    }
}
