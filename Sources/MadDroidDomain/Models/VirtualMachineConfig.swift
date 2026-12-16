import Foundation

public struct VirtualMachinePorts: Codable, Sendable, Equatable, Hashable {
    public let consolePort: UInt16
    public let adbPort: UInt16
    public let grpcPort: UInt16

    public init(consolePort: UInt16, adbPort: UInt16, grpcPort: UInt16) {
        self.consolePort = consolePort
        self.adbPort = adbPort
        self.grpcPort = grpcPort
    }
}

public struct VirtualMachineConfig: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: UUID
    public var name: String
    public var profileID: String
    public var apiLevel: AndroidAPILevel
    public var backend: HypervisorBackendKind
    public var graphicsMode: GraphicsMode
    public var stealthLevel: StealthLevel
    public var cpuCoreCount: Int
    public var ramMegabytes: Int
    public var displayWidth: Int
    public var displayHeight: Int
    public var displayDPI: Int
    public var orientation: DisplayOrientation
    public var maxFPS: Int
    public var ports: VirtualMachinePorts
    public var createdAt: Date
    public var keyboxXMLPath: String?

    public init(
        id: UUID,
        name: String,
        profileID: String,
        apiLevel: AndroidAPILevel,
        backend: HypervisorBackendKind,
        graphicsMode: GraphicsMode,
        stealthLevel: StealthLevel,
        cpuCoreCount: Int,
        ramMegabytes: Int,
        displayWidth: Int,
        displayHeight: Int,
        displayDPI: Int,
        orientation: DisplayOrientation,
        maxFPS: Int,
        ports: VirtualMachinePorts,
        createdAt: Date,
        keyboxXMLPath: String?
    ) {
        self.id = id
        self.name = name
        self.profileID = profileID
        self.apiLevel = apiLevel
        self.backend = backend
        self.graphicsMode = graphicsMode
        self.stealthLevel = stealthLevel
        self.cpuCoreCount = cpuCoreCount
        self.ramMegabytes = ramMegabytes
        self.displayWidth = displayWidth
        self.displayHeight = displayHeight
        self.displayDPI = displayDPI
        self.orientation = orientation
        self.maxFPS = maxFPS
        self.ports = ports
        self.createdAt = createdAt
        self.keyboxXMLPath = keyboxXMLPath
    }
}
