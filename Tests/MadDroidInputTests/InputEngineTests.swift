import MadDroidDomain
import MadDroidInput
import Testing

@Suite("MadDroidInput Engine")
struct InputEngineTests {
    @Test("CoordinateMapper maps normalized points across portrait and landscape orientations")
    func coordinateMapping() throws {
        let mapper = CoordinateMapper()
        let center = try NormalizedPoint(x: 0.5, y: 0.5)

        let portrait = try mapper.toGuestPixels(point: center, guestWidth: 1440, guestHeight: 3120, orientation: .portrait)
        #expect(portrait.x == 720)
        #expect(portrait.y == 1560)

        let landscape = try mapper.toGuestPixels(point: center, guestWidth: 1440, guestHeight: 3120, orientation: .landscapeLeft)
        #expect(landscape.x == 1560)
        #expect(landscape.y == 720)
    }

    @Test("TouchSlotAllocator allocates unique slots and fails fast when exhausted")
    func touchSlotAllocation() async throws {
        let allocator = try TouchSlotAllocator(maximumSlots: 2)
        let s0 = try await allocator.acquireSlot(for: "fingerA")
        let s1 = try await allocator.acquireSlot(for: "fingerB")
        #expect(s0 != s1)

        await #expect(throws: MadDroidError.self) {
            _ = try await allocator.acquireSlot(for: "fingerC")
        }

        await allocator.releaseSlot(for: "fingerA")
        let s2 = try await allocator.acquireSlot(for: "fingerC")
        #expect(s2 == s0)
    }

    @Test("DpadTouchSimulator normalizes diagonal movement to exact radius")
    func dpadDiagonalVector() throws {
        let simulator = DpadTouchSimulator()
        let anchor = try NormalizedPoint(x: 0.2, y: 0.7)
        let target = try simulator.targetPoint(
            anchor: anchor,
            radius: 0.1,
            state: DpadDirectionState(up: true, right: true)
        )
        let dx = target.x - anchor.x
        let dy = target.y - anchor.y
        let distance = (dx * dx + dy * dy).squareRoot()
        #expect(abs(distance - 0.1) < 0.0001)
    }
}
