import Foundation

public protocol HypervisorEngine: Sendable {
    var backendKind: HypervisorBackendKind { get }
    func start(instance: VirtualMachineInstance, profile: DeviceProfile) async throws -> VirtualMachineInstance
    func stop(instance: VirtualMachineInstance) async throws -> VirtualMachineInstance
    func status(for instance: VirtualMachineInstance) async throws -> VirtualMachineState
}
