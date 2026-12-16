import Foundation

public enum MadDroidError: Error, Sendable, Equatable, CustomStringConvertible {
    case missingRequiredBinary(binaryName: String, searchedPath: String)
    case missingRequiredDirectory(directoryName: String, expectedPath: String)
    case missingRequiredFile(fileName: String, expectedPath: String)
    case missingLocalizationCatalog(language: SupportedLanguage)
    case invalidLocalizationCatalog(language: SupportedLanguage, reason: String)
    case missingLocalizationKey(key: String, language: SupportedLanguage)
    case unexpectedLocalizationKeys(keys: [String], language: SupportedLanguage)
    case missingLocalizationArgument(key: String, placeholder: String)
    case profileNotFound(profileID: String)
    case invalidDeviceProfile(profileID: String, violations: [String])
    case duplicateProfileIdentifier(profileID: String)
    case invalidTACPrefix(prefix: String)
    case invalidOUIPrefix(prefix: String)
    case invalidSerialPattern(pattern: String)
    case virtualMachineNotFound(vmID: UUID)
    case virtualMachineAlreadyExists(name: String)
    case invalidVirtualMachineState(vmID: UUID, expected: VirtualMachineState, actual: VirtualMachineState)
    case invalidConfiguration(field: String, reason: String)
    case portExhausted(rangeStart: UInt16, rangeEnd: UInt16)
    case processExecutionFailed(executable: String, arguments: [String], exitCode: Int32, stderr: String)
    case guestCommandFailed(serial: String, command: String, reason: String)
    case consoleProtocolError(port: UInt16, reason: String)
    case stealthDeploymentFailed(vmID: UUID, stage: String, reason: String)
    case auditExecutionFailed(vmID: UUID, reason: String)
    case metalInitializationFailed(reason: String)
    case networkServerFailed(port: UInt16, reason: String)
    case cliArgumentError(reason: String)
    case ioFailure(path: String, operation: String, reason: String)
    case encodingFailure(typeName: String, reason: String)
    case decodingFailure(typeName: String, reason: String)
    case invalidARM64KernelHeader(path: String, observedMagicHex: String)
    case kernelBannerSlotNotFound(path: String)
    case kernelPatchOverflow(slotBytes: Int, replacementBytes: Int)
    case invalidDeviceTreeBlob(path: String, observedMagicHex: String)
    case invalidKeyboxXML(path: String, reason: String)
    case qmpProtocolError(socketPath: String, reason: String)

    public var description: String {
        switch self {
        case let .missingRequiredBinary(binaryName, searchedPath):
            return "Missing required binary '\(binaryName)' at '\(searchedPath)'"
        case let .missingRequiredDirectory(directoryName, expectedPath):
            return "Missing required directory '\(directoryName)' at '\(expectedPath)'"
        case let .missingRequiredFile(fileName, expectedPath):
            return "Missing required file '\(fileName)' at '\(expectedPath)'"
        case let .missingLocalizationCatalog(language):
            return "Missing localization catalog for language '\(language.rawValue)'"
        case let .invalidLocalizationCatalog(language, reason):
            return "Invalid localization catalog for '\(language.rawValue)': \(reason)"
        case let .missingLocalizationKey(key, language):
            return "Missing localization key '\(key)' in language '\(language.rawValue)'"
        case let .unexpectedLocalizationKeys(keys, language):
            return "Unexpected localization keys \(keys) in language '\(language.rawValue)'"
        case let .missingLocalizationArgument(key, placeholder):
            return "Missing argument '\(placeholder)' for localization key '\(key)'"
        case let .profileNotFound(profileID):
            return "Device profile '\(profileID)' was not found"
        case let .invalidDeviceProfile(profileID, violations):
            return "Device profile '\(profileID)' failed validation: \(violations.joined(separator: "; "))"
        case let .duplicateProfileIdentifier(profileID):
            return "Duplicate device profile identifier '\(profileID)'"
        case let .invalidTACPrefix(prefix):
            return "Invalid 8-digit TAC prefix '\(prefix)'"
        case let .invalidOUIPrefix(prefix):
            return "Invalid IEEE OUI prefix '\(prefix)'"
        case let .invalidSerialPattern(pattern):
            return "Invalid OEM serial number pattern '\(pattern)'"
        case let .virtualMachineNotFound(vmID):
            return "Virtual machine '\(vmID.uuidString)' was not found"
        case let .virtualMachineAlreadyExists(name):
            return "Virtual machine named '\(name)' already exists"
        case let .invalidVirtualMachineState(vmID, expected, actual):
            return "Virtual machine '\(vmID.uuidString)' expected state '\(expected.rawValue)' but is '\(actual.rawValue)'"
        case let .invalidConfiguration(field, reason):
            return "Invalid configuration for '\(field)': \(reason)"
        case let .portExhausted(rangeStart, rangeEnd):
            return "No free TCP port available in range \(rangeStart)...\(rangeEnd)"
        case let .processExecutionFailed(executable, arguments, exitCode, stderr):
            return "Process '\(executable) \(arguments.joined(separator: " "))' exited with code \(exitCode): \(stderr)"
        case let .guestCommandFailed(serial, command, reason):
            return "Guest command '\(command)' failed on '\(serial)': \(reason)"
        case let .consoleProtocolError(port, reason):
            return "Emulator console protocol error on port \(port): \(reason)"
        case let .stealthDeploymentFailed(vmID, stage, reason):
            return "Stealth deployment failed for VM '\(vmID.uuidString)' at stage '\(stage)': \(reason)"
        case let .auditExecutionFailed(vmID, reason):
            return "Device fidelity audit failed for VM '\(vmID.uuidString)': \(reason)"
        case let .metalInitializationFailed(reason):
            return "Metal renderer initialization failed: \(reason)"
        case let .networkServerFailed(port, reason):
            return "Local HTTP control server failed on port \(port): \(reason)"
        case let .cliArgumentError(reason):
            return "CLI argument error: \(reason)"
        case let .ioFailure(path, operation, reason):
            return "I/O failure during '\(operation)' on '\(path)': \(reason)"
        case let .encodingFailure(typeName, reason):
            return "Failed to encode '\(typeName)': \(reason)"
        case let .decodingFailure(typeName, reason):
            return "Failed to decode '\(typeName)': \(reason)"
        case let .invalidARM64KernelHeader(path, observedMagicHex):
            return "Invalid ARM64 Linux kernel Image header at '\(path)' (magic \(observedMagicHex), expected 0x644D5241)"
        case let .kernelBannerSlotNotFound(path):
            return "Could not locate 'Linux version ' banner slot in kernel image '\(path)'"
        case let .kernelPatchOverflow(slotBytes, replacementBytes):
            return "Kernel patch overflow: replacement (\(replacementBytes) bytes) exceeds fixed banner slot (\(slotBytes) bytes)"
        case let .invalidDeviceTreeBlob(path, observedMagicHex):
            return "Invalid compiled Device Tree Blob at '\(path)' (magic \(observedMagicHex), expected 0xD00DFEED)"
        case let .invalidKeyboxXML(path, reason):
            return "Invalid hardware attestation Keybox XML at '\(path)': \(reason)"
        case let .qmpProtocolError(socketPath, reason):
            return "QEMU QMP protocol error on '\(socketPath)': \(reason)"
        }
    }
}
