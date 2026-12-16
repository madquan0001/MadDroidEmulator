import Foundation
import MadDroidDomain

public actor LiveSensorBatterySimulator: TelemetrySimulating {
    private let consoleClient: EmulatorConsoleClient
    private var activeTasks: [UUID: Task<Void, Never>] = [:]

    public init(consoleClient: EmulatorConsoleClient = EmulatorConsoleClient()) {
        self.consoleClient = consoleClient
    }

    public func startSimulation(for instance: VirtualMachineInstance, profile: DeviceProfile) async throws {
        stopSimulationSync(vmID: instance.id)

        let region = RegionTelemetry.forCountryISO(instance.identity.countryISO)
        let latOffset = Double.random(in: -0.025...0.025)
        let lonOffset = Double.random(in: -0.025...0.025)
        let geoFixCommand = String(
            format: "geo fix %.6f %.6f %.2f 11",
            region.longitude + lonOffset,
            region.latitude + latOffset,
            region.altitudeMeters
        )
        let magInitialFormatted = region.magneticFieldMicroTesla
            .map { String(format: "%.5f", $0) }
            .joined(separator: ":")

        var initialCommands = [
            "power present true",
            "power ac off",
            "power status discharging",
            "power health good",
            "power capacity \(profile.battery.initialPercent)",
            geoFixCommand
        ]
        if !magInitialFormatted.isEmpty {
            initialCommands.append("sensor set magnetic-field \(magInitialFormatted)")
        }
        _ = try await consoleClient.sendCommands(initialCommands, toConsolePort: instance.config.ports.consolePort)

        let port = instance.config.ports.consolePort
        let sensors = profile.sensors
        let basePercent = profile.battery.initialPercent
        let regionMag = region.magneticFieldMicroTesla
        let client = consoleClient

        let task = Task {
            var tick = 0
            while !Task.isCancelled {
                var commands: [String] = []
                for sensor in sensors where !sensor.baselineValues.isEmpty {
                    let activeBaselines: [Double]
                    if sensor.kind == .magnetometer && regionMag.count == 3 {
                        activeBaselines = regionMag
                    } else {
                        activeBaselines = sensor.baselineValues
                    }
                    let jittered = activeBaselines.map { base in
                        base + Self.gaussianNoise(sigma: sensor.jitterSigma)
                    }
                    let formatted = jittered.map { String(format: "%.5f", $0) }.joined(separator: ":")
                    commands.append("sensor set \(sensor.kind.rawValue) \(formatted)")
                }

                if tick % 30 == 0 {
                    let drift = (tick / 30) % 6
                    let currentPercent = max(20, basePercent - drift)
                    commands.append("power capacity \(currentPercent)")
                }

                if !commands.isEmpty {
                    _ = try? await client.sendCommands(commands, toConsolePort: port)
                }

                tick += 1
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
        }
        activeTasks[instance.id] = task
    }

    public func stopSimulation(for instance: VirtualMachineInstance) async {
        stopSimulationSync(vmID: instance.id)
    }

    public func setGPS(
        for instance: VirtualMachineInstance,
        latitude: Double,
        longitude: Double,
        altitudeMeters: Double
    ) async throws {
        let cmd = String(format: "geo fix %.6f %.6f %.2f", longitude, latitude, altitudeMeters)
        _ = try await consoleClient.sendCommands([cmd], toConsolePort: instance.config.ports.consolePort)
    }

    public func setBattery(
        for instance: VirtualMachineInstance,
        percent: Int,
        state: BatteryChargingState
    ) async throws {
        guard percent >= 1, percent <= 100 else {
            throw MadDroidError.invalidConfiguration(field: "batteryPercent", reason: "Battery percent must be 1...100")
        }
        let acState = (state == .charging || state == .full) ? "on" : "off"
        let commands = [
            "power present true",
            "power ac \(acState)",
            "power status \(state.rawValue)",
            "power capacity \(percent)"
        ]
        _ = try await consoleClient.sendCommands(commands, toConsolePort: instance.config.ports.consolePort)
    }

    private func stopSimulationSync(vmID: UUID) {
        if let existing = activeTasks.removeValue(forKey: vmID) {
            existing.cancel()
        }
    }

    private static func gaussianNoise(sigma: Double) -> Double {
        guard sigma > 0.0 else { return 0.0 }
        let u1 = Double.random(in: Double.leastNonzeroMagnitude..<1.0)
        let u2 = Double.random(in: 0.0..<1.0)
        let z0 = sqrt(-2.0 * log(u1)) * cos(2.0 * Double.pi * u2)
        return z0 * sigma
    }
}
