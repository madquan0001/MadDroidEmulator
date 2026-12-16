import Foundation

public struct VirtualMachinePaths: Codable, Sendable, Equatable, Hashable {
    public let bundleDirectory: URL
    public let configFile: URL
    public let identityFile: URL
    public let avdDirectory: URL
    public let stealthDirectory: URL
    public let kernelDirectory: URL
    public let sharedDirectory: URL
    public let logsDirectory: URL

    public init(bundleDirectory: URL) {
        self.bundleDirectory = bundleDirectory
        self.configFile = bundleDirectory.appendingPathComponent("config.json")
        self.identityFile = bundleDirectory.appendingPathComponent("identity.json")
        self.avdDirectory = bundleDirectory.appendingPathComponent("avd", isDirectory: true)
        self.stealthDirectory = bundleDirectory.appendingPathComponent("stealth", isDirectory: true)
        self.kernelDirectory = bundleDirectory.appendingPathComponent("kernel", isDirectory: true)
        self.sharedDirectory = bundleDirectory.appendingPathComponent("shared", isDirectory: true)
        self.logsDirectory = bundleDirectory.appendingPathComponent("logs", isDirectory: true)
    }
}

public struct VirtualMachineInstance: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let config: VirtualMachineConfig
    public let identity: DeviceIdentity
    public let paths: VirtualMachinePaths
    public var state: VirtualMachineState
    public var processIdentifier: Int32?

    public var id: UUID { config.id }

    public var adbSerial: String {
        switch config.backend {
        case .aospHeadlessHVF:
            return "emulator-\(config.ports.consolePort)"
        case .customQemuHVF:
            return "127.0.0.1:\(config.ports.adbPort)"
        }
    }

    public var qmpControlSocketPath: String {
        let shortID = String(config.id.uuidString.prefix(8)).lowercased()
        return "/tmp/mdq_\(shortID).sock"
    }

    public var qmpFrameSocketPath: String {
        let shortID = String(config.id.uuidString.prefix(8)).lowercased()
        return "/tmp/mdfb_\(shortID).sock"
    }

    public var directInputPort: UInt16 {
        config.ports.consolePort &+ 4000
    }

    public init(
        config: VirtualMachineConfig,
        identity: DeviceIdentity,
        paths: VirtualMachinePaths,
        state: VirtualMachineState,
        processIdentifier: Int32?
    ) {
        self.config = config
        self.identity = identity
        self.paths = paths
        self.state = state
        self.processIdentifier = processIdentifier
    }
}
