import Foundation
import MadDroidDomain

public final class MadDroidBundleStore: VirtualMachineStore {
    private static let bundleExtension = "maddroid"

    private let storageRoot: URL
    private let portAllocator: PortAllocator

    public init(storageRoot: URL, portAllocator: PortAllocator = PortAllocator()) throws {
        self.storageRoot = storageRoot
        self.portAllocator = portAllocator

        do {
            try FileManager.default.createDirectory(at: storageRoot, withIntermediateDirectories: true)
        } catch {
            throw MadDroidError.ioFailure(
                path: storageRoot.path,
                operation: "create_storage_root",
                reason: error.localizedDescription
            )
        }
    }

    public func listAll() throws -> [VirtualMachineInstance] {
        let entries: [URL]
        do {
            entries = try FileManager.default.contentsOfDirectory(
                at: storageRoot,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            )
        } catch {
            throw MadDroidError.ioFailure(
                path: storageRoot.path,
                operation: "list_vm_bundles",
                reason: error.localizedDescription
            )
        }

        let bundles = entries
            .filter { $0.pathExtension == Self.bundleExtension }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }

        var instances: [VirtualMachineInstance] = []
        for bundleURL in bundles {
            instances.append(try loadInstance(at: bundleURL))
        }
        return instances.sorted { $0.config.createdAt < $1.config.createdAt }
    }

    public func load(vmID: UUID) throws -> VirtualMachineInstance {
        let bundleURL = bundleURL(for: vmID)
        guard FileManager.default.fileExists(atPath: bundleURL.path) else {
            throw MadDroidError.virtualMachineNotFound(vmID: vmID)
        }
        return try loadInstance(at: bundleURL)
    }

    public func create(
        request: VirtualMachineCreateRequest,
        identity: DeviceIdentity
    ) throws -> VirtualMachineInstance {
        let trimmedName = request.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw MadDroidError.invalidConfiguration(field: "name", reason: "VM name must not be empty")
        }
        guard request.cpuCoreCount >= 2, request.cpuCoreCount <= 16 else {
            throw MadDroidError.invalidConfiguration(field: "cpuCoreCount", reason: "CPU cores must be within 2...16")
        }
        guard request.ramMegabytes >= 2048, request.ramMegabytes <= 32768 else {
            throw MadDroidError.invalidConfiguration(field: "ramMegabytes", reason: "RAM must be within 2048...32768 MB")
        }
        guard request.maxFPS >= 30, request.maxFPS <= 240 else {
            throw MadDroidError.invalidConfiguration(field: "maxFPS", reason: "Max FPS must be within 30...240")
        }

        let existing = try listAll()
        if existing.contains(where: { $0.config.name.caseInsensitiveCompare(trimmedName) == .orderedSame }) {
            throw MadDroidError.virtualMachineAlreadyExists(name: trimmedName)
        }

        let occupiedPorts = Set(existing.map(\.config.ports.consolePort))
        let ports = try portAllocator.allocatePorts(excluding: occupiedPorts)

        let vmID = UUID()
        let paths = VirtualMachinePaths(bundleDirectory: bundleURL(for: vmID))
        try createBundleDirectories(paths: paths)

        let config = VirtualMachineConfig(
            id: vmID,
            name: trimmedName,
            profileID: request.profile.id,
            apiLevel: request.apiLevel,
            backend: request.backend,
            graphicsMode: request.graphicsMode,
            stealthLevel: request.stealthLevel,
            cpuCoreCount: request.cpuCoreCount,
            ramMegabytes: request.ramMegabytes,
            displayWidth: request.profile.display.widthPixels,
            displayHeight: request.profile.display.heightPixels,
            displayDPI: request.profile.display.densityDPI,
            orientation: .portrait,
            maxFPS: request.maxFPS,
            ports: ports,
            createdAt: Date(),
            keyboxXMLPath: request.keyboxXMLPath
        )

        try writeJSON(config, to: paths.configFile)
        try writeJSON(identity, to: paths.identityFile)

        return VirtualMachineInstance(
            config: config,
            identity: identity,
            paths: paths,
            state: .stopped,
            processIdentifier: nil
        )
    }

    public func clone(
        sourceVMID: UUID,
        newName: String,
        newIdentity: DeviceIdentity
    ) throws -> VirtualMachineInstance {
        let source = try load(vmID: sourceVMID)
        let trimmedName = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw MadDroidError.invalidConfiguration(field: "newName", reason: "Clone name must not be empty")
        }

        let existing = try listAll()
        if existing.contains(where: { $0.config.name.caseInsensitiveCompare(trimmedName) == .orderedSame }) {
            throw MadDroidError.virtualMachineAlreadyExists(name: trimmedName)
        }

        let occupiedPorts = Set(existing.map(\.config.ports.consolePort))
        let ports = try portAllocator.allocatePorts(excluding: occupiedPorts)

        let cloneID = UUID()
        let clonePaths = VirtualMachinePaths(bundleDirectory: bundleURL(for: cloneID))
        try createBundleDirectories(paths: clonePaths)

        let cloneConfig = VirtualMachineConfig(
            id: cloneID,
            name: trimmedName,
            profileID: source.config.profileID,
            apiLevel: source.config.apiLevel,
            backend: source.config.backend,
            graphicsMode: source.config.graphicsMode,
            stealthLevel: source.config.stealthLevel,
            cpuCoreCount: source.config.cpuCoreCount,
            ramMegabytes: source.config.ramMegabytes,
            displayWidth: source.config.displayWidth,
            displayHeight: source.config.displayHeight,
            displayDPI: source.config.displayDPI,
            orientation: source.config.orientation,
            maxFPS: source.config.maxFPS,
            ports: ports,
            createdAt: Date(),
            keyboxXMLPath: source.config.keyboxXMLPath
        )

        try writeJSON(cloneConfig, to: clonePaths.configFile)
        try writeJSON(newIdentity, to: clonePaths.identityFile)

        // Clone APFS copy-on-write userdata disk if already initialized
        let sourceUserdata = source.paths.avdDirectory.appendingPathComponent("userdata-qemu.img")
        if FileManager.default.fileExists(atPath: sourceUserdata.path) {
            let destUserdata = clonePaths.avdDirectory.appendingPathComponent("userdata-qemu.img")
            do {
                try FileManager.default.copyItem(at: sourceUserdata, to: destUserdata)
            } catch {
                throw MadDroidError.ioFailure(
                    path: destUserdata.path,
                    operation: "clone_userdata_disk",
                    reason: error.localizedDescription
                )
            }
        }

        return VirtualMachineInstance(
            config: cloneConfig,
            identity: newIdentity,
            paths: clonePaths,
            state: .stopped,
            processIdentifier: nil
        )
    }

    public func updateConfig(_ config: VirtualMachineConfig) throws -> VirtualMachineInstance {
        let existing = try load(vmID: config.id)
        try writeJSON(config, to: existing.paths.configFile)
        return VirtualMachineInstance(
            config: config,
            identity: existing.identity,
            paths: existing.paths,
            state: existing.state,
            processIdentifier: existing.processIdentifier
        )
    }

    public func delete(vmID: UUID) throws {
        let bundleURL = bundleURL(for: vmID)
        guard FileManager.default.fileExists(atPath: bundleURL.path) else {
            throw MadDroidError.virtualMachineNotFound(vmID: vmID)
        }
        do {
            try FileManager.default.removeItem(at: bundleURL)
        } catch {
            throw MadDroidError.ioFailure(
                path: bundleURL.path,
                operation: "delete_vm_bundle",
                reason: error.localizedDescription
            )
        }
        let symlinkURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Caches/MadDroidEmuAVD/\(vmID.uuidString)")
        try? FileManager.default.removeItem(at: symlinkURL)
    }

    private func bundleURL(for vmID: UUID) -> URL {
        storageRoot.appendingPathComponent("\(vmID.uuidString).\(Self.bundleExtension)", isDirectory: true)
    }

    private func createBundleDirectories(paths: VirtualMachinePaths) throws {
        let dirs = [
            paths.bundleDirectory,
            paths.avdDirectory,
            paths.stealthDirectory,
            paths.kernelDirectory,
            paths.sharedDirectory,
            paths.logsDirectory
        ]
        for dir in dirs {
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            } catch {
                throw MadDroidError.ioFailure(
                    path: dir.path,
                    operation: "create_bundle_directory",
                    reason: error.localizedDescription
                )
            }
        }
    }

    private func loadInstance(at bundleURL: URL) throws -> VirtualMachineInstance {
        let paths = VirtualMachinePaths(bundleDirectory: bundleURL)
        let config: VirtualMachineConfig = try readJSON(from: paths.configFile)
        let identity: DeviceIdentity = try readJSON(from: paths.identityFile)
        let alivePID = RuntimePIDStore().readAlivePID(in: bundleURL)
        return VirtualMachineInstance(
            config: config,
            identity: identity,
            paths: paths,
            state: alivePID != nil ? .running : .stopped,
            processIdentifier: alivePID
        )
    }

    private func readJSON<T: Decodable>(from url: URL) throws -> T {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw MadDroidError.missingRequiredFile(fileName: url.lastPathComponent, expectedPath: url.path)
        }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw MadDroidError.ioFailure(path: url.path, operation: "read_json", reason: error.localizedDescription)
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(T.self, from: data)
        } catch {
            throw MadDroidError.decodingFailure(typeName: String(describing: T.self), reason: error.localizedDescription)
        }
    }

    private func writeJSON<T: Encodable>(_ value: T, to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data: Data
        do {
            data = try encoder.encode(value)
        } catch {
            throw MadDroidError.encodingFailure(typeName: String(describing: T.self), reason: error.localizedDescription)
        }
        do {
            try data.write(to: url, options: .atomic)
        } catch {
            throw MadDroidError.ioFailure(path: url.path, operation: "write_json", reason: error.localizedDescription)
        }
    }
}
