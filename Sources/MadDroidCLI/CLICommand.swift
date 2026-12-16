import Foundation
import MadDroidDomain

public enum CLICommand: Sendable, Equatable {
    case help
    case listProfiles(manufacturer: DeviceManufacturer?)
    case listVMs
    case createVM(
        name: String,
        profileID: String,
        apiLevel: AndroidAPILevel,
        backend: HypervisorBackendKind,
        stealthLevel: StealthLevel,
        graphicsMode: GraphicsMode,
        cpuCores: Int,
        ramMB: Int,
        maxFPS: Int,
        keyboxXMLPath: String?
    )
    case cloneVM(sourceID: UUID, newName: String)
    case deleteVM(vmID: UUID)
    case buildKernelArtifacts(vmID: UUID)
    case startVM(vmID: UUID)
    case stopVM(vmID: UUID)
    case auditVM(vmID: UUID)
    case installAPK(vmID: UUID, apkPath: String)
    case importRealDevice(
        serial: String,
        profileID: String,
        manufacturer: DeviceManufacturer,
        tacPrefix: String,
        wifiOUI: String,
        outputPath: String
    )
    case serveHTTP(port: UInt16)
}

public struct ParsedCLIInvocation: Sendable, Equatable {
    public let language: SupportedLanguage
    public let command: CLICommand

    public init(language: SupportedLanguage, command: CLICommand) {
        self.language = language
        self.command = command
    }
}
