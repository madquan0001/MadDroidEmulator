import Foundation
import MadDroidDomain

public struct RealDeviceProfileImporter: Sendable {
    private let guestBridge: GuestBridge
    private let validator: DeviceProfileValidator

    public init(
        guestBridge: GuestBridge,
        validator: DeviceProfileValidator = DeviceProfileValidator()
    ) {
        self.guestBridge = guestBridge
        self.validator = validator
    }

    public func importProfile(
        fromADBSerial serial: String,
        targetProfileID: String,
        manufacturer: DeviceManufacturer,
        tacPrefix: String,
        wifiOUI: String,
        outputURL: URL
    ) async throws -> DeviceProfile {
        let propsOutput = try await guestBridge.executeShell(serial: serial, command: "getprop")
        let props = parseGetProp(propsOutput)

        let model = try requireProp("ro.product.model", from: props, serial: serial)
        let brand = try requireProp("ro.product.brand", from: props, serial: serial)
        let device = try requireProp("ro.product.device", from: props, serial: serial)
        let productName = try requireProp("ro.product.name", from: props, serial: serial)
        let board = try requireProp("ro.product.board", from: props, serial: serial)
        let boardPlatform = try requireProp("ro.board.platform", from: props, serial: serial)
        let hardware = try requireProp("ro.hardware", from: props, serial: serial)
        let buildID = try requireProp("ro.build.id", from: props, serial: serial)
        let displayID = try requireProp("ro.build.display.id", from: props, serial: serial)
        let incremental = try requireProp("ro.build.version.incremental", from: props, serial: serial)
        let release = try requireProp("ro.build.version.release", from: props, serial: serial)
        let sdkString = try requireProp("ro.build.version.sdk", from: props, serial: serial)
        let securityPatch = try requireProp("ro.build.version.security_patch", from: props, serial: serial)
        let fingerprint = try requireProp("ro.build.fingerprint", from: props, serial: serial)
        let description = try requireProp("ro.build.description", from: props, serial: serial)

        guard let sdkInt = Int(sdkString) else {
            throw MadDroidError.guestCommandFailed(
                serial: serial,
                command: "getprop ro.build.version.sdk",
                reason: "Non-integer SDK value '\(sdkString)'"
            )
        }

        let unameOutput = try await guestBridge.executeShell(serial: serial, command: "uname -r")
        let versionOutput = try await guestBridge.executeShell(serial: serial, command: "cat /proc/version")
        let wmSize = try await guestBridge.executeShell(serial: serial, command: "wm size")
        let wmDensity = try await guestBridge.executeShell(serial: serial, command: "wm density")

        let (width, height) = try parseDisplaySize(wmSize, serial: serial)
        let dpi = try parseDisplayDensity(wmDensity, serial: serial)

        let oemPrefix = manufacturer.requiredOEMPropertyPrefix
        var oemProperties: [String: String] = [:]
        for (key, value) in props where key.hasPrefix(oemPrefix) {
            oemProperties[key] = value
        }
        if oemProperties.isEmpty {
            throw MadDroidError.guestCommandFailed(
                serial: serial,
                command: "getprop",
                reason: "No OEM properties found with required prefix '\(oemPrefix)'"
            )
        }

        let gpuRenderer = try requireProp("ro.hardware.egl", from: props, serial: serial)
        let gpuVendor: GPUVendor = gpuRenderer.lowercased().contains("mali") ? .armMali : .qualcommAdreno

        let profile = DeviceProfile(
            id: targetProfileID,
            manufacturer: manufacturer,
            marketingName: model,
            modelCode: model,
            codename: device,
            architecture: .arm64V8a,
            ramMegabytes: 12288,
            storageGigabytes: 256,
            soc: SoCSpecification(
                vendor: gpuVendor == .qualcommAdreno ? .qualcomm : .arm,
                marketingName: boardPlatform,
                socModelCode: boardPlatform,
                boardPlatform: boardPlatform,
                hardwareName: hardware,
                bootHardwareName: hardware,
                cpuHardwareLine: boardPlatform,
                featuresLine: "fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics",
                kernelRelease: unameOutput.trimmingCharacters(in: .whitespacesAndNewlines),
                kernelVersionString: versionOutput.trimmingCharacters(in: .whitespacesAndNewlines),
                inputTouchDeviceName: "touchscreen",
                batterySupplyName: "battery",
                clusters: [
                    CPUClusterSpec(
                        name: "cluster-0",
                        coreCount: 8,
                        implementerHex: "0x41",
                        architecture: 8,
                        variantHex: "0x0",
                        partHex: "0xd81",
                        revision: 1,
                        maxFrequencyKHz: 3000000,
                        bogoMIPS: "38.40"
                    )
                ]
            ),
            gpu: GPUSpecification(
                vendor: gpuVendor,
                glVendor: gpuVendor.rawValue,
                glRenderer: gpuRenderer,
                glVersion: "OpenGL ES 3.2",
                glShadingLanguageVersion: "OpenGL ES GLSL ES 3.20",
                vulkanVendorID: gpuVendor.expectedVulkanVendorID,
                vulkanDeviceID: 0x43050A01,
                vulkanDriverVersion: 0x800002FA,
                vulkanAPIVersion: 0x00403011,
                vulkanDeviceName: gpuRenderer,
                eglVendor: "Android"
            ),
            display: DisplaySpecification(
                widthPixels: width,
                heightPixels: height,
                densityDPI: dpi,
                refreshRateHz: 120,
                hasPunchHoleCutout: true,
                supportsWideColorGamut: true,
                supportsHDR10: true
            ),
            build: PartitionBuildProperties(
                brand: brand,
                manufacturer: manufacturer.rawValue,
                model: model,
                device: device,
                productName: productName,
                board: board,
                buildID: buildID,
                displayID: displayID,
                incremental: incremental,
                releaseVersion: release,
                sdkInt: sdkInt,
                securityPatchDate: securityPatch,
                fingerprint: fingerprint,
                buildDescription: description,
                buildTags: "release-keys",
                buildType: "user",
                buildUser: "builder",
                buildHost: "build-host",
                buildDateUTC: Int(Date().timeIntervalSince1970),
                firstAPILevel: sdkInt,
                oemProperties: oemProperties
            ),
            telephony: TelephonySpecification(
                tacPrefixes: [tacPrefix],
                wifiOUIPrefixes: [wifiOUI],
                bluetoothOUIPrefixes: [wifiOUI],
                serialPrefix: "R5CX",
                serialLength: 11,
                defaultCountryISO: "vn",
                defaultMCC: "452",
                defaultMNC: "04",
                defaultOperatorName: "Viettel",
                defaultTimezone: "Asia/Ho_Chi_Minh",
                defaultLocale: "vi-VN"
            ),
            battery: BatterySpecification(
                capacityMah: 5000,
                initialPercent: 80,
                nominalVoltageMillivolts: 4150,
                nominalTemperatureDeciCelsius: 320,
                technology: "Li-ion"
            ),
            sensors: [],
            systemFeatures: [],
            userAgentTemplate: "Mozilla/5.0 (Linux; Android \(release); \(model) Build/\(buildID); wv) AppleWebKit/537.36"
        )

        try validator.validate(profile)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let encoded = try encoder.encode(profile)
        try encoded.write(to: outputURL, options: .atomic)
        return profile
    }

    private func parseGetProp(_ raw: String) -> [String: String] {
        var result: [String: String] = [:]
        for line in raw.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard trimmed.hasPrefix("["),
                  let separatorRange = trimmed.range(of: "]: [") else {
                continue
            }
            let key = String(trimmed[trimmed.index(after: trimmed.startIndex)..<separatorRange.lowerBound])
            let valueStart = separatorRange.upperBound
            guard trimmed.hasSuffix("]"), valueStart <= trimmed.index(before: trimmed.endIndex) else {
                continue
            }
            let value = String(trimmed[valueStart..<trimmed.index(before: trimmed.endIndex)])
            result[key] = value
        }
        return result
    }

    private func requireProp(_ key: String, from props: [String: String], serial: String) throws -> String {
        guard let value = props[key], !value.isEmpty else {
            throw MadDroidError.guestCommandFailed(
                serial: serial,
                command: "getprop \(key)",
                reason: "Required property '\(key)' is missing or empty on source device"
            )
        }
        return value
    }

    private func parseDisplaySize(_ output: String, serial: String) throws -> (Int, Int) {
        let tokens = output.split { $0 == " " || $0 == "\n" || $0 == "\r" }
        for token in tokens where token.contains("x") {
            let parts = token.split(separator: "x")
            if parts.count == 2, let w = Int(parts[0]), let h = Int(parts[1]), w > 0, h > 0 {
                return (w, h)
            }
        }
        throw MadDroidError.guestCommandFailed(serial: serial, command: "wm size", reason: "Cannot parse '\(output)'")
    }

    private func parseDisplayDensity(_ output: String, serial: String) throws -> Int {
        let tokens = output.split { $0 == " " || $0 == "\n" || $0 == "\r" }
        for token in tokens.reversed() {
            if let value = Int(token), value > 0 {
                return value
            }
        }
        throw MadDroidError.guestCommandFailed(serial: serial, command: "wm density", reason: "Cannot parse '\(output)'")
    }
}
