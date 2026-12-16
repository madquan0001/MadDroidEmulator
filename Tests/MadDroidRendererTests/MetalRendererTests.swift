import MadDroidDomain
import MadDroidRenderer
import Testing

@Suite("MadDroidRenderer Apple Silicon Metal")
struct MetalRendererTests {
    @Test("MetalDisplayRenderer initializes real Apple GPU device and compiles DisplayQuad.metal pipeline")
    func metalPipelineCompilation() throws {
        let renderer = try MetalDisplayRenderer()
        #expect(!renderer.device.name.isEmpty)
        #expect(renderer.frameRing.latestTexture() == nil)
    }
}
