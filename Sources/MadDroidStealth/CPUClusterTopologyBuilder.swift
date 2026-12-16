import Foundation
import MadDroidDomain

public struct ComputedCoreTopology: Sendable, Equatable {
    public let coreIndex: Int
    public let clusterIndex: Int
    public let midrEL1Value: UInt64
    public let midrHex: String
    public let ofCompatible: String
    public let capacity: Int
    public let minFreqKHz: Int
    public let curFreqKHz: Int
    public let maxFreqKHz: Int
    public let availableFreqsKHz: [Int]
    public let relatedCPUs: String
    public let clusterCPUsHex: String
    public let clusterCPUsList: String
    public let scalingDriver: String
    public let bogoMIPS: String
    public let implementerHex: String
    public let architecture: Int
    public let variantHex: String
    public let partHex: String
    public let revision: Int
}

public struct CPUClusterTopologyBuilder: Sendable {
    public init() {}

    public func buildCoreTopologies(for profile: DeviceProfile) throws -> [ComputedCoreTopology] {
        let scoredClusters: [(cluster: CPUClusterSpec, rawScore: Double)] = profile.soc.clusters.map { cluster in
            let ipc = microarchitectureIPCFactor(forPartHex: cluster.partHex)
            return (cluster, Double(cluster.maxFrequencyKHz) * ipc)
        }
        guard let maxRawScore = scoredClusters.map(\.rawScore).max(), maxRawScore > 0.0 else {
            throw MadDroidError.invalidDeviceProfile(
                profileID: profile.id,
                violations: ["Profile must declare at least one CPU cluster with positive maxFrequencyKHz"]
            )
        }

        let totalCores = profile.soc.clusters.reduce(0) { $0 + $1.coreCount }
        let hexMaskWidth = max(2, (totalCores + 3) / 4)
        let cpufreqDriver = profile.soc.vendor.cpufreqDriverName
        var results: [ComputedCoreTopology] = []
        var coreCursor = 0

        for (clusterIdx, entry) in scoredClusters.enumerated() {
            let cluster = entry.cluster
            let coreRange = coreCursor..<(coreCursor + cluster.coreCount)
            let relatedCPUs = coreRange.map(String.init).joined(separator: " ")

            var clusterMask: UInt64 = 0
            for cpuIdx in coreRange where cpuIdx < 64 {
                clusterMask |= (1 << UInt64(cpuIdx))
            }
            let clusterCPUsHex = String(format: "%0*llx", hexMaskWidth, clusterMask)
            let clusterCPUsList: String
            if cluster.coreCount <= 1 {
                clusterCPUsList = "\(coreRange.lowerBound)"
            } else {
                clusterCPUsList = "\(coreRange.lowerBound)-\(coreRange.upperBound - 1)"
            }

            let midrValue = try encodeMIDR(cluster: cluster, profileID: profile.id)
            let midrHex = String(format: "0x%016llx", midrValue)
            let compatible = armCompatibleString(forPartHex: cluster.partHex)
            let normalizedCapacity = Int(((entry.rawScore / maxRawScore) * 1024.0).rounded())
            let capacity = max(200, min(1024, normalizedCapacity))
            let minFreq = alignFrequencyKHz(max(300_000, Int(Double(cluster.maxFrequencyKHz) * 0.22)))
            let freqSteps = buildAvailableFrequencyList(
                minKHz: minFreq,
                maxKHz: cluster.maxFrequencyKHz,
                clusterIndex: clusterIdx
            )
            let curFreq = freqSteps[(freqSteps.count * 2) / 3]

            for cpuIdx in coreRange {
                results.append(
                    ComputedCoreTopology(
                        coreIndex: cpuIdx,
                        clusterIndex: clusterIdx,
                        midrEL1Value: midrValue,
                        midrHex: midrHex,
                        ofCompatible: compatible,
                        capacity: capacity,
                        minFreqKHz: minFreq,
                        curFreqKHz: curFreq,
                        maxFreqKHz: cluster.maxFrequencyKHz,
                        availableFreqsKHz: freqSteps,
                        relatedCPUs: relatedCPUs,
                        clusterCPUsHex: clusterCPUsHex,
                        clusterCPUsList: clusterCPUsList,
                        scalingDriver: cpufreqDriver,
                        bogoMIPS: cluster.bogoMIPS,
                        implementerHex: cluster.implementerHex,
                        architecture: cluster.architecture,
                        variantHex: cluster.variantHex,
                        partHex: cluster.partHex,
                        revision: cluster.revision
                    )
                )
            }
            coreCursor += cluster.coreCount
        }

        return results
    }

    private func encodeMIDR(cluster: CPUClusterSpec, profileID: String) throws -> UInt64 {
        let impl = try parseHexUInt64(cluster.implementerHex, field: "implementerHex", profileID: profileID)
        let variant = try parseHexUInt64(cluster.variantHex, field: "variantHex", profileID: profileID)
        let part = try parseHexUInt64(cluster.partHex, field: "partHex", profileID: profileID)
        let rev = UInt64(max(0, cluster.revision) & 0xF)
        return ((impl & 0xFF) << 24) | ((variant & 0xF) << 20) | (0xF << 16) | ((part & 0xFFF) << 4) | rev
    }

    private func parseHexUInt64(_ raw: String, field: String, profileID: String) throws -> UInt64 {
        let cleaned = raw.lowercased().hasPrefix("0x") ? String(raw.dropFirst(2)) : raw
        guard let value = UInt64(cleaned, radix: 16) else {
            throw MadDroidError.invalidDeviceProfile(
                profileID: profileID,
                violations: ["Invalid hex value '\(raw)' for CPU cluster \(field)"]
            )
        }
        return value
    }

    /// Relative single-thread IPC weight per ARM microarchitecture for authentic Linux EAS cpu_capacity.
    private func microarchitectureIPCFactor(forPartHex partHex: String) -> Double {
        switch partHex.lowercased() {
        case "0xd05": return 0.48 // Cortex-A55
        case "0xd46": return 0.54 // Cortex-A510
        case "0xd80": return 0.58 // Cortex-A520
        case "0xd0b": return 0.76 // Cortex-A76
        case "0xd41": return 0.78 // Cortex-A78
        case "0xd47": return 0.81 // Cortex-A710
        case "0xd4d": return 0.83 // Cortex-A715
        case "0xd81": return 0.85 // Cortex-A720
        case "0xd44": return 0.94 // Cortex-X1
        case "0xd48": return 0.96 // Cortex-X2
        case "0xd4e": return 0.98 // Cortex-X3
        case "0xd82": return 1.00 // Cortex-X4
        case "0xd85": return 1.00 // Cortex-X925
        default: return 0.75
        }
    }

    private func armCompatibleString(forPartHex partHex: String) -> String {
        switch partHex.lowercased() {
        case "0xd80": return "arm,cortex-a520"
        case "0xd81": return "arm,cortex-a720"
        case "0xd82": return "arm,cortex-x4"
        case "0xd85": return "arm,cortex-x925"
        case "0xd46": return "arm,cortex-a510"
        case "0xd47": return "arm,cortex-a710"
        case "0xd48": return "arm,cortex-x2"
        case "0xd4d": return "arm,cortex-a715"
        case "0xd4e": return "arm,cortex-x3"
        case "0xd05": return "arm,cortex-a55"
        case "0xd0b": return "arm,cortex-a76"
        case "0xd41": return "arm,cortex-a78"
        case "0xd44": return "arm,cortex-x1"
        default: return "arm,armv8"
        }
    }

    private func alignFrequencyKHz(_ khz: Int) -> Int {
        let step = 19_200
        return max(step, ((khz + (step / 2)) / step) * step)
    }

    private func buildAvailableFrequencyList(minKHz: Int, maxKHz: Int, clusterIndex: Int) -> [Int] {
        guard maxKHz > minKHz else {
            return [maxKHz]
        }
        // Authentic non-uniform SoC OPP curves (distinct step counts & concave voltage/freq spacing per cluster)
        let curves: [[Double]] = [
            [0.00, 0.08, 0.17, 0.26, 0.36, 0.46, 0.56, 0.65, 0.74, 0.83, 0.92, 1.00],                 // 12 OPPs (Little)
            [0.00, 0.07, 0.15, 0.23, 0.32, 0.41, 0.50, 0.58, 0.67, 0.76, 0.84, 0.92, 1.00],           // 13 OPPs (Mid-A)
            [0.00, 0.06, 0.13, 0.20, 0.28, 0.36, 0.44, 0.52, 0.59, 0.67, 0.74, 0.81, 0.88, 0.94, 1.00], // 15 OPPs (Mid-B)
            [0.00, 0.07, 0.14, 0.22, 0.31, 0.39, 0.48, 0.57, 0.65, 0.73, 0.80, 0.87, 0.94, 1.00]      // 14 OPPs (Prime)
        ]
        let curve = curves[clusterIndex % curves.count]
        var freqs: [Int] = []
        for frac in curve {
            let candidate: Int
            if frac >= 1.0 {
                candidate = maxKHz
            } else {
                candidate = alignFrequencyKHz(minKHz + Int((Double(maxKHz - minKHz) * frac).rounded()))
            }
            if freqs.last != candidate && candidate <= maxKHz {
                freqs.append(candidate)
            }
        }
        if freqs.last != maxKHz {
            freqs.append(maxKHz)
        }
        return freqs
    }
}
