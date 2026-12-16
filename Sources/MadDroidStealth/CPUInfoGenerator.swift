import MadDroidDomain

public struct CPUInfoGenerator: Sendable {
    public init() {}

    public func generate(soc: SoCSpecification, identity: DeviceIdentity) throws -> String {
        guard !soc.clusters.isEmpty else {
            throw MadDroidError.invalidConfiguration(
                field: "soc.clusters",
                reason: "SoC must contain at least one CPU cluster to generate /proc/cpuinfo"
            )
        }

        var lines: [String] = []
        var processorIndex = 0

        for cluster in soc.clusters {
            for _ in 0..<cluster.coreCount {
                lines.append("processor\t: \(processorIndex)")
                lines.append("BogoMIPS\t: \(cluster.bogoMIPS)")
                lines.append("Features\t: \(soc.featuresLine)")
                lines.append("CPU implementer\t: \(cluster.implementerHex)")
                lines.append("CPU architecture: \(cluster.architecture)")
                lines.append("CPU variant\t: \(cluster.variantHex)")
                lines.append("CPU part\t: \(cluster.partHex)")
                lines.append("CPU revision\t: \(cluster.revision)")
                lines.append("")
                processorIndex += 1
            }
        }

        lines.append("Hardware\t: \(soc.cpuHardwareLine)")
        lines.append("")
        return lines.joined(separator: "\n")
    }
}
