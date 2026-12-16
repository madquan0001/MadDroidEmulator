public protocol TelemetrySimulating: Sendable {
    func startSimulation(for instance: VirtualMachineInstance, profile: DeviceProfile) async throws
    func stopSimulation(for instance: VirtualMachineInstance) async
    func setGPS(for instance: VirtualMachineInstance, latitude: Double, longitude: Double, altitudeMeters: Double) async throws
    func setBattery(for instance: VirtualMachineInstance, percent: Int, state: BatteryChargingState) async throws
}
