public protocol DeviceAuditing: Sendable {
    func runAudit(instance: VirtualMachineInstance, profile: DeviceProfile) async throws -> AuditReport
}
