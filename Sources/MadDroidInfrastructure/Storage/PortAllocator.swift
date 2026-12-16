import Foundation
import MadDroidDomain

public struct PortAllocator: Sendable {
    private static let consolePortStart: UInt16 = 5554
    private static let consolePortEnd: UInt16 = 5680
    private static let grpcPortBaseOffset: UInt16 = 3000

    public init() {}

    public func allocatePorts(excluding occupiedConsolePorts: Set<UInt16>) throws -> VirtualMachinePorts {
        var candidate = Self.consolePortStart
        while candidate <= Self.consolePortEnd {
            if !occupiedConsolePorts.contains(candidate) {
                let adbPort = candidate + 1
                let grpcPort = candidate + Self.grpcPortBaseOffset
                return VirtualMachinePorts(
                    consolePort: candidate,
                    adbPort: adbPort,
                    grpcPort: grpcPort
                )
            }
            candidate += 2
        }
        throw MadDroidError.portExhausted(
            rangeStart: Self.consolePortStart,
            rangeEnd: Self.consolePortEnd
        )
    }
}
