import Foundation

public struct VirtualMachineCreateRequest: Sendable, Equatable {
    public let name: String
    public let profile: DeviceProfile
    public let apiLevel: AndroidAPILevel
    public let backend: HypervisorBackendKind
    public let graphicsMode: GraphicsMode
    public let stealthLevel: StealthLevel
    public let cpuCoreCount: Int
    public let ramMegabytes: Int
    public let maxFPS: Int
    public let keyboxXMLPath: String?

    public init(
        name: String,
        profile: DeviceProfile,
        apiLevel: AndroidAPILevel,
        backend: HypervisorBackendKind,
        graphicsMode: GraphicsMode,
        stealthLevel: StealthLevel,
        cpuCoreCount: Int,
        ramMegabytes: Int,
        maxFPS: Int,
        keyboxXMLPath: String?
    ) {
        self.name = name
        self.profile = profile
        self.apiLevel = apiLevel
        self.backend = backend
        self.graphicsMode = graphicsMode
        self.stealthLevel = stealthLevel
        self.cpuCoreCount = cpuCoreCount
        self.ramMegabytes = ramMegabytes
        self.maxFPS = maxFPS
        self.keyboxXMLPath = keyboxXMLPath
    }
}

public protocol VirtualMachineStore: Sendable {
    func listAll() throws -> [VirtualMachineInstance]
    func load(vmID: UUID) throws -> VirtualMachineInstance
    func create(request: VirtualMachineCreateRequest, identity: DeviceIdentity) throws -> VirtualMachineInstance
    func clone(sourceVMID: UUID, newName: String, newIdentity: DeviceIdentity) throws -> VirtualMachineInstance
    func updateConfig(_ config: VirtualMachineConfig) throws -> VirtualMachineInstance
    func delete(vmID: UUID) throws
}
