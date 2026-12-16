import MadDroidDomain

public actor TouchSlotAllocator {
    private let maximumSlots: Int
    private var activeOwners: [String: Int] = [:]
    private var usedSlots: Set<Int> = []

    public init(maximumSlots: Int = 10) throws {
        guard maximumSlots > 0 else {
            throw MadDroidError.invalidConfiguration(
                field: "maximumSlots",
                reason: "maximumSlots must be strictly positive"
            )
        }
        self.maximumSlots = maximumSlots
    }

    public func acquireSlot(for ownerID: String) throws -> Int {
        if let existing = activeOwners[ownerID] {
            return existing
        }
        for candidate in 0..<maximumSlots where !usedSlots.contains(candidate) {
            activeOwners[ownerID] = candidate
            usedSlots.insert(candidate)
            return candidate
        }
        throw MadDroidError.invalidConfiguration(
            field: "touchSlots",
            reason: "All \(maximumSlots) multi-touch slots are occupied"
        )
    }

    public func releaseSlot(for ownerID: String) {
        guard let slot = activeOwners.removeValue(forKey: ownerID) else {
            return
        }
        usedSlots.remove(slot)
    }

    public var occupiedCount: Int {
        usedSlots.count
    }
}
