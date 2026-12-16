import MadDroidDomain
import MadDroidProfile
import Testing

@Suite("MadDroidProfile Engine")
struct DeviceProfileEngineTests {
    @Test("Bundled real device profiles load and pass strict cross-layer validation")
    func bundledProfilesAreValid() throws {
        let repo = JSONDeviceProfileRepository()
        let profiles = try repo.loadAllProfiles()
        #expect(profiles.count == 5)

        let s24 = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")
        #expect(s24.manufacturer == .samsung)
        #expect(s24.modelCode == "SM-S928B")
        #expect(s24.soc.totalCoreCount == 8)
        #expect(s24.gpu.glRenderer == "Adreno (TM) 750")
        #expect(s24.gpu.vulkanVendorID == 0x5143)
        #expect(s24.display.widthPixels == 1440)
        #expect(s24.display.heightPixels == 3120)

        let xiaomi = try repo.loadProfile(byID: "xiaomi_14_pro")
        #expect(xiaomi.manufacturer == .xiaomi)

        let sony = try repo.loadProfile(byID: "sony_xperia_1_v")
        #expect(sony.manufacturer == .sony)
        #expect(sony.display.heightPixels == 3840)
    }

    @Test("Validator rejects cross-layer GPU vendor mismatch and emulator artifacts")
    func validatorRejectsCorruptedProfile() throws {
        let repo = JSONDeviceProfileRepository()
        let s24 = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")

        let corruptedGPU = GPUSpecification(
            vendor: .qualcommAdreno,
            glVendor: "Qualcomm",
            glRenderer: "Goldfish Emulated GPU",
            glVersion: s24.gpu.glVersion,
            glShadingLanguageVersion: s24.gpu.glShadingLanguageVersion,
            vulkanVendorID: 0x106B,
            vulkanDeviceID: s24.gpu.vulkanDeviceID,
            vulkanDriverVersion: s24.gpu.vulkanDriverVersion,
            vulkanAPIVersion: s24.gpu.vulkanAPIVersion,
            vulkanDeviceName: "Apple M4 Pro",
            eglVendor: "Android"
        )

        let badProfile = DeviceProfile(
            id: "broken_s24",
            manufacturer: s24.manufacturer,
            marketingName: s24.marketingName,
            modelCode: s24.modelCode,
            codename: s24.codename,
            architecture: s24.architecture,
            ramMegabytes: s24.ramMegabytes,
            storageGigabytes: s24.storageGigabytes,
            soc: s24.soc,
            gpu: corruptedGPU,
            display: s24.display,
            build: s24.build,
            telephony: s24.telephony,
            battery: s24.battery,
            sensors: s24.sensors,
            systemFeatures: s24.systemFeatures,
            userAgentTemplate: s24.userAgentTemplate
        )

        let validator = DeviceProfileValidator()
        #expect(throws: MadDroidError.self) {
            try validator.validate(badProfile)
        }
    }

    @Test("Generated S24 Ultra identity has valid Luhn IMEI, Samsung OUI MAC, and 11-char R5CX serial")
    func identityGenerationFidelity() throws {
        let repo = JSONDeviceProfileRepository()
        let s24 = try repo.loadProfile(byID: "samsung_galaxy_s24_ultra")
        let factory = DeviceIdentityFactory()
        let imeiValidator = LuhnIMEIGenerator()

        let identity = try factory.generateIdentity(for: s24)
        #expect(imeiValidator.isValidIMEI(identity.imei))
        #expect(s24.telephony.tacPrefixes.contains(String(identity.imei.prefix(8))))
        #expect(s24.telephony.wifiOUIPrefixes.contains(String(identity.wifiMACAddress.prefix(8))))
        #expect(identity.serialNumber.hasPrefix("R5CX"))
        #expect(identity.serialNumber.count == 11)
        #expect(identity.androidID.count == 16)
    }
}
