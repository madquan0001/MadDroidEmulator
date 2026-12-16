public enum VirtualMachineState: String, Codable, Sendable, CaseIterable, Hashable {
    case stopped
    case booting
    case running
    case paused
    case stopping
    case error
}
