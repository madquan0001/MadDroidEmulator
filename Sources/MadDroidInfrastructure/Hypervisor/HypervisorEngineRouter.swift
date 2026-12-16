import Foundation
import MadDroidDomain

public final class HypervisorEngineRouter: HypervisorEngine {
    public let backendKind: HypervisorBackendKind = .aospHeadlessHVF

    private let engines: [HypervisorBackendKind: HypervisorEngine]

    public init(aospEngine: HypervisorEngine, customQemuEngine: HypervisorEngine) {
        self.engines = [
            .aospHeadlessHVF: aospEngine,
            .customQemuHVF: customQemuEngine
        ]
    }

    public func start(instance: VirtualMachineInstance, profile: DeviceProfile) async throws -> VirtualMachineInstance {
        let engine = try resolveEngine(for: instance.config.backend)
        return try await engine.start(instance: instance, profile: profile)
    }

    public func stop(instance: VirtualMachineInstance) async throws -> VirtualMachineInstance {
        let engine = try resolveEngine(for: instance.config.backend)
        return try await engine.stop(instance: instance)
    }

    public func status(for instance: VirtualMachineInstance) async throws -> VirtualMachineState {
        let engine = try resolveEngine(for: instance.config.backend)
        return try await engine.status(for: instance)
    }

    private func resolveEngine(for kind: HypervisorBackendKind) throws -> HypervisorEngine {
        guard let engine = engines[kind] else {
            throw MadDroidError.invalidConfiguration(
                field: "backend",
                reason: "No hypervisor engine registered for backend '\(kind.rawValue)'"
            )
        }
        return engine
    }
}
