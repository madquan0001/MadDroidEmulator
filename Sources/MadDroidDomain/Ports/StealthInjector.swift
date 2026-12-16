public protocol StealthInjector: Sendable {
    func prepareHostPayload(instance: VirtualMachineInstance, profile: DeviceProfile) throws
    func deployAndActivate(instance: VirtualMachineInstance, profile: DeviceProfile) async throws
}
