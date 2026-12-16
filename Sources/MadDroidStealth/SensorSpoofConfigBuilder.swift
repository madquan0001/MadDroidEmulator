import Foundation
import MadDroidDomain

public struct SensorBinaryPatchEntry: Sendable, Equatable {
    public let originalToken: String
    public let replacementToken: String

    public init(originalToken: String, replacementToken: String) throws {
        guard replacementToken.utf8.count <= originalToken.utf8.count else {
            throw MadDroidError.invalidConfiguration(
                field: "sensorSpoof.\(originalToken)",
                reason: "Replacement '\(replacementToken)' (\(replacementToken.utf8.count) bytes) exceeds in-place ELF slot '\(originalToken)' (\(originalToken.utf8.count) bytes)"
            )
        }
        self.originalToken = originalToken
        self.replacementToken = replacementToken
    }
}

public struct SensorSpoofConfigBuilder: Sendable {
    private let topologyBuilder: CPUClusterTopologyBuilder

    public init(topologyBuilder: CPUClusterTopologyBuilder = CPUClusterTopologyBuilder()) {
        self.topologyBuilder = topologyBuilder
    }

    public func buildEntries(for profile: DeviceProfile) throws -> [SensorBinaryPatchEntry] {
        var byKind: [SensorKind: SensorHardwareSpec] = [:]
        for spec in profile.sensors {
            byKind[spec.kind] = spec
        }

        guard let accel = byKind[.accelerometer] else {
            throw MadDroidError.invalidDeviceProfile(
                profileID: profile.id,
                violations: ["Profile must declare an accelerometer sensor for HAL spoofing"]
            )
        }

        var entries: [SensorBinaryPatchEntry] = []

        // Vendor string inside android.hardware.sensors@2.1-impl.ranchu.so
        try entries.append(
            SensorBinaryPatchEntry(
                originalToken: "The Android Open Source Project",
                replacementToken: accel.vendor
            )
        )

        // Accelerometer (+ uncalibrated)
        try entries.append(
            SensorBinaryPatchEntry(
                originalToken: "Goldfish 3-axis Accelerometer",
                replacementToken: accel.chipName
            )
        )
        try entries.append(
            SensorBinaryPatchEntry(
                originalToken: "Goldfish 3-axis Accelerometer Uncalibrated",
                replacementToken: "\(accel.chipName) (Uncal)"
            )
        )

        // Gyroscope (+ uncalibrated)
        if let gyro = byKind[.gyroscope] {
            try entries.append(
                SensorBinaryPatchEntry(
                    originalToken: "Goldfish 3-axis Gyroscope",
                    replacementToken: gyro.chipName
                )
            )
            try entries.append(
                SensorBinaryPatchEntry(
                    originalToken: "Goldfish 3-axis Gyroscope (uncalibrated)",
                    replacementToken: "\(gyro.chipName) (Uncal)"
                )
            )
        }

        // Magnetometer (+ uncalibrated)
        if let mag = byKind[.magnetometer] {
            try entries.append(
                SensorBinaryPatchEntry(
                    originalToken: "Goldfish 3-axis Magnetic field sensor",
                    replacementToken: mag.chipName
                )
            )
            try entries.append(
                SensorBinaryPatchEntry(
                    originalToken: "Goldfish 3-axis Magnetic field sensor (uncalibrated)",
                    replacementToken: "\(mag.chipName) (Uncal)"
                )
            )
        }

        // Light sensor (slot is 21 bytes: "Goldfish Light sensor")
        if let light = byKind[.light] {
            let fittedLightName: String
            if light.chipName.utf8.count <= "Goldfish Light sensor".utf8.count {
                fittedLightName = light.chipName
            } else {
                fittedLightName = light.chipName.replacingOccurrences(of: " Ambient Light", with: " Light")
            }
            try entries.append(
                SensorBinaryPatchEntry(
                    originalToken: "Goldfish Light sensor",
                    replacementToken: fittedLightName
                )
            )
        }

        // Proximity
        if let prox = byKind[.proximity] {
            try entries.append(
                SensorBinaryPatchEntry(
                    originalToken: "Goldfish Proximity sensor",
                    replacementToken: prox.chipName
                )
            )
        } else {
            try entries.append(
                SensorBinaryPatchEntry(
                    originalToken: "Goldfish Proximity sensor",
                    replacementToken: "Proximity Sensor"
                )
            )
        }

        // Pressure / Barometer
        if let pressure = byKind[.pressure] {
            try entries.append(
                SensorBinaryPatchEntry(
                    originalToken: "Goldfish Pressure sensor",
                    replacementToken: pressure.chipName
                )
            )
        }

        // Remaining generic Goldfish virtual sensors
        try entries.append(
            SensorBinaryPatchEntry(
                originalToken: "Goldfish Orientation sensor",
                replacementToken: "Orientation Sensor"
            )
        )
        try entries.append(
            SensorBinaryPatchEntry(
                originalToken: "Goldfish Ambient Temperature sensor",
                replacementToken: "Ambient Temp Sensor"
            )
        )
        try entries.append(
            SensorBinaryPatchEntry(
                originalToken: "Goldfish Humidity sensor",
                replacementToken: "Relative Humidity"
            )
        )
        try entries.append(
            SensorBinaryPatchEntry(
                originalToken: "Goldfish Heart rate sensor",
                replacementToken: "Optical Heart Rate"
            )
        )

        return entries
    }

    public func serializeAsTSV(for profile: DeviceProfile, countryISO: String) throws -> String {
        let entries = try buildEntries(for: profile)
        var lines = entries.map { "\($0.originalToken)\t\($0.replacementToken)" }

        // Profile-driven hardware metadata for Ring-0 input/battery drivers, CPU sysfs topology & Sensors HAL calibration
        lines.append("#META\ttouch\t\(profile.soc.inputTouchDeviceName)\t\(profile.manufacturer.usbVendorIDHex)")
        lines.append("#META\tbattery\t\(profile.battery.capacityMah)\t\(profile.battery.nominalVoltageMillivolts)\t\(profile.battery.nominalTemperatureDeciCelsius)")

        let coreTopologies = try topologyBuilder.buildCoreTopologies(for: profile)
        for core in coreTopologies {
            let availFreqs = core.availableFreqsKHz.map(String.init).joined(separator: " ")
            lines.append(
                "#CPU\t\(core.coreIndex)\t\(core.midrHex)\t\(core.ofCompatible)\t\(core.capacity)\t\(core.minFreqKHz)\t\(core.curFreqKHz)\t\(core.maxFreqKHz)\t\(availFreqs)\t\(core.clusterIndex)\t\(core.relatedCPUs)\t\(core.scalingDriver)"
            )
        }

        let region = RegionTelemetry.forCountryISO(countryISO)
        for spec in profile.sensors {
            guard let baseline = spec.baselineValues.first else {
                throw MadDroidError.invalidDeviceProfile(
                    profileID: profile.id,
                    violations: ["Sensor '\(spec.chipName)' must provide at least one baseline value"]
                )
            }
            let baselineField: String
            if spec.kind == .magnetometer && region.magneticFieldMicroTesla.count == 3 {
                baselineField = region.magneticFieldMicroTesla
                    .map { String(format: "%.2f", $0) }
                    .joined(separator: ",")
            } else {
                baselineField = "\(baseline)"
            }
            for androidType in androidSensorTypes(for: spec.kind) {
                lines.append("#CAL\t\(androidType)\t\(spec.vendor)\t\(spec.jitterSigma)\t\(baselineField)")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private func androidSensorTypes(for kind: SensorKind) -> [Int] {
        switch kind {
        case .accelerometer: return [1, 35]
        case .magnetometer: return [2, 14]
        case .gyroscope: return [4, 16]
        case .light: return [5]
        case .pressure: return [6]
        case .proximity: return [8]
        case .humidity: return [12]
        case .temperature: return [13]
        }
    }
}
