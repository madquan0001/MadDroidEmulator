import Foundation
import MadDroidDomain

public struct CLIArgumentParser: Sendable {
    public init() {}

    public func parse(arguments: [String]) throws -> ParsedCLIInvocation {
        var args = Array(arguments.dropFirst())
        var language: SupportedLanguage = .vietnamese

        if args.count >= 2, args[0] == "--lang" {
            guard let parsedLang = SupportedLanguage(rawValue: args[1]) else {
                throw MadDroidError.cliArgumentError(
                    reason: "Unsupported language '\(args[1])'. Allowed: \(SupportedLanguage.allCases.map(\.rawValue).joined(separator: ", "))"
                )
            }
            language = parsedLang
            args.removeFirst(2)
        }

        guard let subcommand = args.first else {
            return ParsedCLIInvocation(language: language, command: .help)
        }
        let options = try parseKeyValueOptions(Array(args.dropFirst()))

        switch subcommand {
        case "help", "--help", "-h":
            return ParsedCLIInvocation(language: language, command: .help)

        case "profiles":
            let brand: DeviceManufacturer?
            if let rawBrand = options["--manufacturer"] {
                guard let parsed = DeviceManufacturer(rawValue: rawBrand) else {
                    throw MadDroidError.cliArgumentError(reason: "Unknown manufacturer '\(rawBrand)'")
                }
                brand = parsed
            } else {
                brand = nil
            }
            return ParsedCLIInvocation(language: language, command: .listProfiles(manufacturer: brand))

        case "list":
            return ParsedCLIInvocation(language: language, command: .listVMs)

        case "create":
            let name = try requireOption("--name", in: options)
            let profileID = try requireOption("--profile", in: options)
            let apiRaw = try requireOption("--api", in: options)
            let stealthRaw = try requireOption("--stealth", in: options)
            let gpuRaw = try requireOption("--gpu", in: options)
            let cpuRaw = try requireOption("--cpu", in: options)
            let ramRaw = try requireOption("--ram", in: options)
            let fpsRaw = try requireOption("--fps", in: options)

            let backend: HypervisorBackendKind
            if let backendRaw = options["--backend"] {
                guard let parsedBackend = HypervisorBackendKind(rawValue: backendRaw) else {
                    throw MadDroidError.cliArgumentError(reason: "Invalid --backend '\(backendRaw)'")
                }
                backend = parsedBackend
            } else {
                backend = .aospHeadlessHVF
            }

            let keyboxXMLPath = options["--keybox"]

            guard let api = AndroidAPILevel(rawValue: apiRaw) else {
                throw MadDroidError.cliArgumentError(reason: "Invalid --api '\(apiRaw)'")
            }
            guard let stealth = StealthLevel(rawValue: stealthRaw) else {
                throw MadDroidError.cliArgumentError(reason: "Invalid --stealth '\(stealthRaw)'")
            }
            guard let graphics = GraphicsMode(rawValue: gpuRaw) else {
                throw MadDroidError.cliArgumentError(reason: "Invalid --gpu '\(gpuRaw)'")
            }
            guard let cpu = Int(cpuRaw), let ram = Int(ramRaw), let fps = Int(fpsRaw) else {
                throw MadDroidError.cliArgumentError(reason: "--cpu, --ram, and --fps must be integers")
            }
            return ParsedCLIInvocation(
                language: language,
                command: .createVM(
                    name: name,
                    profileID: profileID,
                    apiLevel: api,
                    backend: backend,
                    stealthLevel: stealth,
                    graphicsMode: graphics,
                    cpuCores: cpu,
                    ramMB: ram,
                    maxFPS: fps,
                    keyboxXMLPath: keyboxXMLPath
                )
            )

        case "clone":
            let sourceID = try requireUUIDOption("--id", in: options)
            let newName = try requireOption("--name", in: options)
            return ParsedCLIInvocation(language: language, command: .cloneVM(sourceID: sourceID, newName: newName))

        case "delete":
            let vmID = try requireUUIDOption("--id", in: options)
            return ParsedCLIInvocation(language: language, command: .deleteVM(vmID: vmID))

        case "build-kernel":
            let vmID = try requireUUIDOption("--id", in: options)
            return ParsedCLIInvocation(language: language, command: .buildKernelArtifacts(vmID: vmID))

        case "start":
            let vmID = try requireUUIDOption("--id", in: options)
            return ParsedCLIInvocation(language: language, command: .startVM(vmID: vmID))

        case "stop":
            let vmID = try requireUUIDOption("--id", in: options)
            return ParsedCLIInvocation(language: language, command: .stopVM(vmID: vmID))

        case "audit":
            let vmID = try requireUUIDOption("--id", in: options)
            return ParsedCLIInvocation(language: language, command: .auditVM(vmID: vmID))

        case "install-apk":
            let vmID = try requireUUIDOption("--id", in: options)
            let apkPath = try requireOption("--apk", in: options)
            return ParsedCLIInvocation(language: language, command: .installAPK(vmID: vmID, apkPath: apkPath))

        case "import-real":
            let serial = try requireOption("--serial", in: options)
            let profileID = try requireOption("--profile", in: options)
            let brandRaw = try requireOption("--manufacturer", in: options)
            let tac = try requireOption("--tac", in: options)
            let oui = try requireOption("--oui", in: options)
            let output = try requireOption("--output", in: options)
            guard let manufacturer = DeviceManufacturer(rawValue: brandRaw) else {
                throw MadDroidError.cliArgumentError(reason: "Unknown manufacturer '\(brandRaw)'")
            }
            return ParsedCLIInvocation(
                language: language,
                command: .importRealDevice(
                    serial: serial,
                    profileID: profileID,
                    manufacturer: manufacturer,
                    tacPrefix: tac,
                    wifiOUI: oui,
                    outputPath: output
                )
            )

        case "server":
            let portRaw = try requireOption("--port", in: options)
            guard let port = UInt16(portRaw), port >= 1024 else {
                throw MadDroidError.cliArgumentError(reason: "Invalid --port '\(portRaw)' (must be 1024...65535)")
            }
            return ParsedCLIInvocation(language: language, command: .serveHTTP(port: port))

        default:
            throw MadDroidError.cliArgumentError(reason: "Unknown subcommand '\(subcommand)'")
        }
    }

    private func parseKeyValueOptions(_ tokens: [String]) throws -> [String: String] {
        var result: [String: String] = [:]
        var index = 0
        while index < tokens.count {
            let key = tokens[index]
            guard key.hasPrefix("--") else {
                throw MadDroidError.cliArgumentError(reason: "Unexpected positional argument '\(key)'")
            }
            guard index + 1 < tokens.count else {
                throw MadDroidError.cliArgumentError(reason: "Missing value for option '\(key)'")
            }
            result[key] = tokens[index + 1]
            index += 2
        }
        return result
    }

    private func requireOption(_ key: String, in map: [String: String]) throws -> String {
        guard let value = map[key], !value.isEmpty else {
            throw MadDroidError.cliArgumentError(reason: "Required option '\(key)' is missing")
        }
        return value
    }

    private func requireUUIDOption(_ key: String, in map: [String: String]) throws -> UUID {
        let raw = try requireOption(key, in: map)
        guard let uuid = UUID(uuidString: raw) else {
            throw MadDroidError.cliArgumentError(reason: "Option '\(key)' requires a valid UUID, got '\(raw)'")
        }
        return uuid
    }
}
